#[path = "../../../../findings/WO-MORPH-08C/resolved_validation.rs"]
#[allow(dead_code)]
mod resolved_validation;
#[path = "../../../../findings/WO-MORPH-08C/transaction_bodies.rs"]
pub(super) mod transaction_bodies;
use super::*;
use ckb_testtool::ckb_types::core::{Capacity, ScriptHashType};
use morph_core::types::{FactoryRight, FactoryRightId, FactoryRightKind};
use morph_core::{
    FactoryMultiAssetMaterialisation, FactoryMultiAssetReducedRelease, FactoryParticipantKey,
    FactoryReducedReleasePayout, FactoryReducedReleaseRight, MultiAssetValue, VaultAsset,
};
use morph_script_common::factory_multi_asset as factory;
use transaction_bodies::{
    build_phase_transaction, build_reduced_child_body, build_reduced_release_body, sign_fee_input,
};

fn as_hash(raw: &[u8]) -> [u8; 32] {
    let mut out = [0; 32];
    out.copy_from_slice(raw);
    out
}

fn right_records(amounts: [u128; 3]) -> Vec<FactoryRight> {
    (1..=3)
        .zip(amounts)
        .map(|(member, quantity)| FactoryRight {
            id: FactoryRightId {
                participant: [member; 32],
                subchannel: [0; 32],
                kind: FactoryRightKind::ReserveClaim,
                asset_type: None,
            },
            quantity,
        })
        .collect()
}

fn encode_right_records(rights: &[FactoryRight]) -> Vec<u8> {
    let mut raw = Vec::new();
    for right in rights {
        raw.extend_from_slice(&right.id.participant);
        raw.extend_from_slice(&right.id.subchannel);
        raw.push(1);
        raw.push(0);
        raw.extend_from_slice(&[0; 32]);
        raw.extend_from_slice(&right.quantity.to_le_bytes());
    }
    raw
}

fn claims(amounts: [u128; 3]) -> (Vec<u8>, [u8; 32]) {
    let rights = right_records(amounts);
    let raw = encode_right_records(&rights);
    let root = factory_right_sparse_root(&rights).unwrap();
    assert_eq!(
        morph_script_common::factory_rights_sparse_root(&raw).unwrap(),
        root
    );
    (raw, root)
}

fn phase_data(
    base: &[u8],
    revision: u64,
    root: [u8; 32],
    phase: u8,
    epoch: [u8; 32],
    seq: u64,
    opening: [u8; 32],
) -> Vec<u8> {
    let mut fields = factory::FactoryMultiAssetStateHeader::parse(base)
        .unwrap()
        .fields();
    fields.update_number = revision;
    fields.state_root = root;
    let raw = fields.encode().unwrap();
    factory::FactoryMultiAssetStateHeader::parse(&raw)
        .unwrap()
        .phase_fields(phase, &epoch, seq, &opening)
        .unwrap()
}

fn frame(
    op: u16,
    state_point: &[u8],
    duration: u64,
    manifest: &[u8],
    points: &[u8],
    rights: &[u8],
    with_signatures: bool,
) -> Vec<u8> {
    let sig = if with_signatures {
        encode_factory_all_participant_signatures(&factory_auth(&[0; 32], 3)).unwrap()
    } else {
        Vec::new()
    };
    let mut raw = vec![0; factory::FACTORY_ADJUDICATION_HEADER_LEN];
    raw[..8].copy_from_slice(factory::FACTORY_ADJUDICATION_MAGIC);
    raw[8..10].copy_from_slice(&factory::FACTORY_ADJUDICATION_FORMAT.to_le_bytes());
    raw[10..12].copy_from_slice(&op.to_le_bytes());
    raw[12..20].copy_from_slice(&duration.to_le_bytes());
    raw[20..22].copy_from_slice(&(manifest.len() as u16).to_le_bytes());
    raw[22..24].copy_from_slice(&((points.len() / 36) as u16).to_le_bytes());
    raw[24..26].copy_from_slice(&(sig.len() as u16).to_le_bytes());
    raw[28..64].copy_from_slice(state_point);
    raw.extend_from_slice(manifest);
    raw.extend_from_slice(points);
    raw.extend_from_slice(rights);
    raw.extend_from_slice(&sig);
    raw
}

fn sign_frame(raw: &mut [u8], digest: &[u8; 32]) {
    let sig = encode_factory_all_participant_signatures(&factory_auth(digest, 3)).unwrap();
    let start = raw.len() - sig.len();
    raw[start..].copy_from_slice(&sig);
}

fn tx_with_frame(tx: &TransactionView, raw: &[u8]) -> TransactionView {
    let witness = WitnessArgs::new_builder()
        .input_type(Some(Bytes::copy_from_slice(raw)).pack())
        .build();
    let mut witnesses: Vec<_> = tx.witnesses().into_iter().collect();
    if witnesses.is_empty() {
        witnesses.push(witness.as_bytes().pack());
    } else {
        witnesses[0] = witness.as_bytes().pack();
    }
    tx.as_advanced_builder().set_witnesses(witnesses).build()
}

pub(super) fn fee_wallet<C: BuildContext>(
    context: &mut C,
    key: &SigningKey,
) -> (Script, Vec<CellDep>) {
    let lock_code = context.deploy_cell(Bytes::from(
        &include_bytes!(
            "../../../../vendor/ckb-system-scripts-0.5.4/specs/cells/secp256k1_blake160_sighash_all"
        )[..],
    ));
    let secp_data =
        context.deploy_cell(Bytes::from(
            &include_bytes!(
                "../../../../vendor/ckb-system-scripts-0.5.4/specs/cells/secp256k1_data"
            )[..],
        ));
    let mut args = [0; 20];
    args.copy_from_slice(&blake2b256(&[&pubkey(key)])[..20]);
    let lock = context
        .build_script_with_hash_type(
            &lock_code,
            ScriptHashType::Data,
            Bytes::copy_from_slice(&args),
        )
        .expect("standard CKB secp256k1-blake160 sighash wallet lock");
    let deps = vec![
        CellDep::new_builder().out_point(lock_code).build(),
        CellDep::new_builder().out_point(secp_data).build(),
    ];
    (lock, deps)
}

pub(super) fn create_fee_input<C: BuildContext>(
    context: &mut C,
    key: &SigningKey,
    capacity: u64,
) -> (
    ckb_testtool::ckb_types::packed::OutPoint,
    Script,
    Vec<CellDep>,
) {
    let (lock, deps) = fee_wallet(context, key);
    let out_point = research_cell(
        context,
        CellOutput::new_builder()
            .capacity(capacity)
            .lock(lock.clone())
            .build(),
        Bytes::new(),
    );
    (out_point, lock, deps)
}

fn phase_tx<C: BuildContext>(
    f: &mut FactoryFixture<C>,
    source: &TransactionView,
    data: &[u8],
    frame: &[u8],
    since: u64,
) -> TransactionView {
    phase_tx_with_fee(f, source, data, frame, since, 5_000_000)
}

fn phase_tx_with_fee<C: BuildContext>(
    f: &mut FactoryFixture<C>,
    source: &TransactionView,
    data: &[u8],
    frame: &[u8],
    since: u64,
    fee_shannons: u64,
) -> TransactionView {
    let fee_key = signing_key(8);
    let (fee, fee_lock, fee_deps) =
        create_fee_input(&mut f.template.context, &fee_key, 100_000_000_000);
    let tx = build_phase_transaction(
        point(source, 0),
        f.factory_state_lock.clone(),
        f.factory_type.clone(),
        fee,
        fee_lock,
        fee_deps,
        CELL_CAPACITY,
        100_000_000_000,
        data,
        frame,
        since,
        fee_shannons,
    );
    let tx = f.template.context.complete_tx(tx);
    sign_fee_input(tx, 1, &fee_key)
}

// Pure transaction construction: callers supply resolved cells and dependencies.
// Signing and VM execution remain separate, so changing an input requires re-signing.

fn log_vm_metrics<C: BuildContext>(
    context: &C,
    operation: &str,
    tx: &TransactionView,
    cycles: u64,
    frame_bytes: Option<usize>,
) {
    let input_capacity: u64 = tx
        .inputs()
        .into_iter()
        .map(|input| {
            let capacity: u64 = context
                .get_cell(&input.previous_output())
                .expect("VM input cell exists")
                .0
                .capacity()
                .unpack();
            capacity
        })
        .sum();
    let output_capacity: u64 = tx
        .outputs()
        .into_iter()
        .map(|output| {
            let capacity: u64 = output.capacity().unpack();
            capacity
        })
        .sum();
    assert!(input_capacity >= output_capacity);
    let state_data = tx.outputs_data().get(0).unwrap().raw_data();
    let state_output = tx.outputs().get(0).unwrap();
    let state_capacity: u64 = state_output.capacity().unpack();
    let state_lock_script_packed_bytes = state_output.lock().as_slice().len();
    let state_lock_script_capacity_bytes = 32 + 1 + state_output.lock().args().raw_data().len();
    let state_type_script_packed_bytes = state_output
        .type_()
        .to_opt()
        .map(|script| script.as_slice().len())
        .unwrap_or(0);
    let state_type_script_capacity_bytes = state_output
        .type_()
        .to_opt()
        .map(|script| 32 + 1 + script.args().raw_data().len())
        .unwrap_or(0);
    let state_cell_output_packed_bytes = state_output.as_slice().len();
    let state_serialized_occupied_bytes =
        8 + state_lock_script_capacity_bytes + state_type_script_capacity_bytes + state_data.len();
    let state_occupied = state_output
        .occupied_capacity(Capacity::bytes(state_data.len()).unwrap())
        .unwrap()
        .as_u64();
    let state_occupied_from_serialized = Capacity::bytes(state_serialized_occupied_bytes)
        .unwrap()
        .as_u64();
    assert_eq!(state_occupied, state_occupied_from_serialized);
    let witness_bytes = tx
        .witnesses()
        .get(0)
        .map(|witness| witness.raw_data().len())
        .unwrap_or(0);
    eprintln!(
        "Factory VM {operation}: cycles={cycles} tx_bytes={} witness0_bytes={witness_bytes} frame_bytes={} state_data_bytes={} state_cell_output_packed_bytes={state_cell_output_packed_bytes} state_lock_script_packed_bytes={state_lock_script_packed_bytes} state_lock_script_capacity_bytes={state_lock_script_capacity_bytes} state_type_script_packed_bytes={state_type_script_packed_bytes} state_type_script_capacity_bytes={state_type_script_capacity_bytes} state_serialized_occupied_bytes={state_serialized_occupied_bytes} state_occupied_shannons={state_occupied} state_capacity_shannons={} fee_shannons={}",
        tx.data().as_slice().len(),
        frame_bytes.map_or(0, |size| size),
        state_data.len(),
        state_capacity,
        input_capacity - output_capacity,
    );
}

fn export_transactions(fixtures: &[(&str, TransactionView)]) {
    let Some(path) = std::env::var_os("WO_MORPH_07_FIXTURES") else {
        return;
    };
    let transactions: Vec<_> = fixtures
        .iter()
        .map(|(name, tx)| {
            serde_json::json!({
                "name": name,
                "raw_transaction_hash": format!("0x{}", hex::encode(tx.hash().as_slice())),
                "packed_transaction_hex": format!("0x{}", hex::encode(tx.data().as_slice())),
            })
        })
        .collect();
    let artifact = serde_json::json!({
        "schema": "morph.wo_morph_07_vm_transactions.v1",
        "provenance": "Deterministic CKB-VM research fixtures with fixed test-only keys and test Context cells; not signed by production wallets and not broadcastable.",
        "transactions": transactions,
    });
    let path = std::path::PathBuf::from(path);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("create fixture directory");
    }
    std::fs::write(path, serde_json::to_vec_pretty(&artifact).unwrap())
        .expect("write CKB-VM transactions");
}

fn bound_fixture(duration: u64) -> (FactoryFixture, TransactionView, Vec<u8>, Vec<u8>, Vec<u8>) {
    bound_fixture_with_retention(duration, true)
}

fn bound_terminal_fixture(
    duration: u64,
) -> (FactoryFixture, TransactionView, Vec<u8>, Vec<u8>, Vec<u8>) {
    bound_fixture_with_retention(duration, false)
}

fn bound_fixture_with_retention(
    duration: u64,
    retain: bool,
) -> (FactoryFixture, TransactionView, Vec<u8>, Vec<u8>, Vec<u8>) {
    bound_fixture_with_context(fixture_context(), duration, retain)
}

fn bound_fixture_with_context<C: BuildContext>(
    context: C,
    duration: u64,
    retain: bool,
) -> (
    FactoryFixture<C>,
    TransactionView,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
) {
    let mut f = build_factory_profile_with_context(context, 0, true, 1, retain, 3, false);
    let mut source = f.plan.source.clone();
    source.vaults[0].value.business_ckb = 900_000_000_000;
    let (rights, root) = claims([300_000_000_000; 3]);
    let mut header = f.header;
    header.content_root = source.commitment().unwrap();
    header.outpoint_root = [0; 32];
    header.state_root = root;
    header.challenge_policy_commitment = blake2b256(&[
        factory::FACTORY_ADJUDICATION_POLICY_DOMAIN,
        &duration.to_le_bytes(),
    ]);
    let mut data: Vec<_> = f.root.outputs_data().into_iter().collect();
    data[0] = Bytes::from(header.encode().unwrap().to_vec()).pack();
    let mut root_outputs: Vec<_> = f.root.outputs().into_iter().collect();
    root_outputs[1] = root_outputs[1]
        .clone()
        .as_builder()
        .capacity(source.vaults[0].value.capacity().unwrap())
        .build();
    let authenticated = f.template.context.authenticated_fixture_funding();
    let root_wallet = f
        .template
        .context
        .get_cell(&f.root.inputs().get(0).unwrap().previous_output())
        .unwrap()
        .0
        .lock();
    let funding = research_cell(
        &mut f.template.context,
        CellOutput::new_builder()
            .capacity(1_000_000_000_000)
            .lock(root_wallet.clone())
            .build(),
        Bytes::new(),
    );
    let mut root_inputs: Vec<_> = f.root.inputs().into_iter().collect();
    root_inputs.push(CellInput::new_builder().previous_output(funding).build());
    let input_capacity: u64 = root_inputs
        .iter()
        .map(|input| {
            let cell = f
                .template
                .context
                .get_cell(&input.previous_output())
                .unwrap()
                .0;
            let capacity: u64 = cell.capacity().unpack();
            capacity
        })
        .sum();
    let output_capacity: u64 = root_outputs
        .iter()
        .map(|output| {
            let capacity: u64 = output.capacity().unpack();
            capacity
        })
        .sum();
    let change = input_capacity
        .checked_sub(output_capacity)
        .unwrap()
        .checked_sub(5_000_000)
        .unwrap();
    root_outputs.push(
        CellOutput::new_builder()
            .capacity(change)
            .lock(root_wallet)
            .build(),
    );
    data.push(Bytes::new().pack());
    let unsigned = f
        .root
        .as_advanced_builder()
        .set_outputs(root_outputs)
        .set_outputs_data(data)
        .set_inputs(root_inputs)
        .build();
    let digest = factory::FactoryMultiAssetStateHeader::parse(&header.encode().unwrap())
        .unwrap()
        .root_funding_signing_digest(&unsigned.hash().unpack())
        .unwrap();
    let root_tx = unsigned
        .as_advanced_builder()
        .set_witnesses(vec![
            fs_witness(
                factory::FACTORY_STATE_WITNESS_ROOT,
                &source,
                &[],
                &factory_auth(&digest, 3),
            )
            .pack(),
        ])
        .build();
    let root_tx = if authenticated {
        let last = root_tx.inputs().len() - 1;
        transaction_bodies::sign_wallet_group(root_tx, &[0, last], &signing_key(8))
    } else {
        root_tx
    };
    if let Some(root_cycles) = f.template.context.verify_candidate(&root_tx, MAX_CYCLES) {
        log_vm_metrics(
            &f.template.context,
            "root funding",
            &root_tx,
            root_cycles,
            None,
        );
    }
    materialise(&mut f.template.context, &root_tx);
    f.root = root_tx.clone();
    let vault_points: Vec<_> = (0..source.vaults.len())
        .map(|i| MultiAssetOutPoint {
            tx_hash: root_tx.hash().unpack(),
            index: (i + 1) as u32,
        })
        .collect();
    header.outpoint_root = multi_asset_outpoint_commitment(&source, &vault_points).unwrap();

    let mut inputs: Vec<_> = f.active.inputs().into_iter().collect();
    inputs[0] = inputs[0]
        .clone()
        .as_builder()
        .previous_output(point(&root_tx, 0))
        .build();
    let mut outputs_data: Vec<_> = f.active.outputs_data().into_iter().collect();
    outputs_data[0] = Bytes::from(header.encode().unwrap().to_vec()).pack();
    let mut deps: Vec<_> = f.active.cell_deps().into_iter().collect();
    for (i, dep) in deps.iter_mut().take(source.vaults.len()).enumerate() {
        *dep = dep
            .clone()
            .as_builder()
            .out_point(point(&root_tx, i + 1))
            .build();
    }
    let activated = f
        .active
        .as_advanced_builder()
        .set_inputs(inputs)
        .set_outputs_data(outputs_data)
        .set_cell_deps(deps)
        .set_witnesses(vec![
            fs_witness(
                factory::FACTORY_STATE_WITNESS_ACTIVATE,
                &source,
                &vault_points,
                &[],
            )
            .pack(),
        ])
        .build();
    let activated = if authenticated {
        sign_fee_input(activated, 1, &signing_key(8))
    } else {
        activated
    };
    if let Some(activation_cycles) = f.template.context.verify_candidate(&activated, MAX_CYCLES) {
        log_vm_metrics(
            &f.template.context,
            "activation",
            &activated,
            activation_cycles,
            None,
        );
    }
    materialise(&mut f.template.context, &activated);

    let manifest = source.encode().unwrap();
    let mut point_raw = Vec::new();
    for i in 0..source.vaults.len() {
        point_raw.extend_from_slice(point(&root_tx, i + 1).as_slice());
    }
    f.header = header;
    f.plan.source = source;
    f.plan.source_outpoints = vault_points;
    (f, activated, manifest, point_raw, rights)
}

fn epoch_for(
    old: &factory::FactoryMultiAssetStateHeader<'_>,
    witness: &factory::FactoryAdjudicationWitness<'_>,
    point: &[u8],
    lock: &[u8; 32],
    ty: &[u8; 32],
) -> [u8; 32] {
    blake2b256(&[
        b"CKB_MORPH_FACTORY_EPOCH_ID_V1",
        point,
        old.chain_id(),
        old.factory_id(),
        ty,
        lock,
        old.participants_commitment(),
        old.access_manifest_root(),
        old.non_interference_digest(),
        old.challenge_policy_commitment(),
        old.state_root(),
        old.content_root(),
        old.outpoint_root(),
        &(old.vault_count() as u16).to_le_bytes(),
        &CELL_CAPACITY.to_le_bytes(),
        &witness.challenge_blocks().to_le_bytes(),
        witness.manifest().as_bytes(),
        witness.points(),
    ])
}

fn opened<C: BuildContext>(
    f: &mut FactoryFixture<C>,
    source: &TransactionView,
    manifest: &[u8],
    points: &[u8],
    rights: &[u8],
    duration: u64,
) -> (TransactionView, [u8; 32]) {
    let state_point = point(source, 0);
    let old_data = source.outputs_data().get(0).unwrap().raw_data();
    let old = factory::FactoryMultiAssetStateHeader::parse(&old_data).unwrap();
    let lock = f.factory_state_lock.calc_script_hash().unpack();
    let ty = f.factory_type.calc_script_hash().unpack();
    let mut raw = frame(
        factory::FACTORY_ADJUDICATION_OPEN,
        state_point.as_slice(),
        duration,
        manifest,
        points,
        rights,
        true,
    );
    let parsed = factory::FactoryAdjudicationWitness::parse(&raw).unwrap();
    let epoch = epoch_for(&old, &parsed, state_point.as_slice(), &lock, &ty);
    let new_data = phase_data(
        &old_data,
        old.update_number() + 1,
        as_hash(old.state_root()),
        factory::FACTORY_PHASE_OPEN,
        epoch,
        0,
        as_hash(old.state_root()),
    );
    let draft = phase_tx(f, source, &new_data, &raw, 0);
    let digest = parsed
        .opening_digest(
            &epoch,
            &draft.hash().unpack(),
            state_point.as_slice(),
            &lock,
            &ty,
            CELL_CAPACITY,
        )
        .unwrap();
    sign_frame(&mut raw, &digest);
    let tx = tx_with_frame(&draft, &raw);
    assert_eq!(
        tx.hash(),
        draft.hash(),
        "witness signatures do not alter the raw transaction hash"
    );
    if let Some(cycles) = f.template.context.verify_candidate(&tx, MAX_CYCLES) {
        log_vm_metrics(
            &f.template.context,
            "epoch opening",
            &tx,
            cycles,
            Some(raw.len()),
        );
    }
    materialise(&mut f.template.context, &tx);
    (tx, epoch)
}

fn cert_frame<C: BuildContext>(
    f: &FactoryFixture<C>,
    source: &TransactionView,
    manifest: &[u8],
    points: &[u8],
    rights: &[u8],
    duration: u64,
    sequence: u64,
    epoch: [u8; 32],
    op: u16,
) -> Vec<u8> {
    let state_point = point(source, 0);
    let source_outputs = source.outputs_data();
    let source_data = source_outputs.get(0).unwrap().raw_data();
    let header = factory::FactoryMultiAssetStateHeader::parse(&source_data).unwrap();
    let mut raw = frame(
        op,
        state_point.as_slice(),
        duration,
        manifest,
        points,
        rights,
        true,
    );
    let parsed = factory::FactoryAdjudicationWitness::parse(&raw).unwrap();
    let digest = parsed
        .certificate_digest(
            &header,
            &epoch,
            sequence,
            f.factory_type.calc_script_hash().as_slice(),
        )
        .unwrap();
    sign_frame(&mut raw, &digest);
    raw
}

fn publish<C: BuildContext>(
    f: &mut FactoryFixture<C>,
    source: &TransactionView,
    manifest: &[u8],
    points: &[u8],
    rights: &[u8],
    root: [u8; 32],
    duration: u64,
    seq: u64,
    epoch: [u8; 32],
    op: u16,
) -> TransactionView {
    let old_data = source.outputs_data().get(0).unwrap().raw_data();
    let old = factory::FactoryMultiAssetStateHeader::parse(&old_data).unwrap();
    let data = phase_data(
        &old_data,
        old.update_number() + 1,
        root,
        factory::FACTORY_PHASE_CHALLENGING,
        epoch,
        seq,
        as_hash(old.opening_rights_root()),
    );
    let raw = cert_frame(
        f, source, manifest, points, rights, duration, seq, epoch, op,
    );
    let tx = phase_tx(f, source, &data, &raw, 0);
    if let Some(cycles) = f.template.context.verify_candidate(&tx, MAX_CYCLES) {
        log_vm_metrics(
            &f.template.context,
            "certificate publication/correction",
            &tx,
            cycles,
            Some(raw.len()),
        );
    }
    materialise(&mut f.template.context, &tx);
    tx
}

fn phase_context(header: &factory::FactoryMultiAssetStateHeader<'_>) -> Vec<u8> {
    let mut tuple = Vec::with_capacity(73);
    tuple.push(header.phase());
    tuple.extend_from_slice(header.epoch_id());
    tuple.extend_from_slice(&header.certificate_sequence().to_le_bytes());
    tuple.extend_from_slice(header.opening_rights_root());
    let mut context = Vec::with_capacity(146);
    context.extend_from_slice(&tuple);
    context.extend_from_slice(&tuple);
    context
}

// Construct the raw custody-changing body from resolved inputs. The caller
// supplies dependencies and must bind fresh operation and fee signatures.

fn reduced_alice_transaction<C: BuildContext>(
    f: &mut FactoryFixture<C>,
    source_state: &TransactionView,
    rights_before: [u128; 3],
    payout_capacity: u64,
) -> TransactionView {
    let source = f.plan.source.clone();
    let points = f.plan.source_outpoints.clone();
    assert_eq!(source.vaults.len(), 1);
    assert_eq!(source.vaults[0].asset, VaultAsset::Ckb);
    assert_eq!(points.len(), 1);
    let state_data = source_state.outputs_data().get(0).unwrap().raw_data();
    let before_state = factory::FactoryMultiAssetStateHeader::parse(&state_data).unwrap();
    let before = before_state.fields();
    let before_rights = right_records(rights_before);
    let mut after_rights = before_rights.clone();
    after_rights[0].quantity -= payout_capacity as u128;
    let mut retained = source.clone();
    let payout_reserve = 10_000_000_000u64;
    let payout_business = payout_capacity - payout_reserve;
    retained.vaults[0].value.reserve -= payout_reserve;
    retained.vaults[0].value.business_ckb -= payout_business;
    let after_root = factory_right_sparse_root(&after_rights).unwrap();
    let payout = FactoryReducedReleasePayout {
        asset: VaultAsset::Ckb,
        value: MultiAssetValue {
            reserve: payout_reserve,
            business_ckb: payout_business,
            amount: 0,
        },
        lock_script: f.template.locks[0].as_slice().to_vec(),
        output_index: 2,
    };
    let alice = &before_rights[0].id;
    let right = FactoryReducedReleaseRight {
        before: factory_right_sparse_proof_compact(&before_rights, alice).unwrap(),
        after: factory_right_sparse_proof_compact(&after_rights, alice).unwrap(),
    };
    let members = factory_auth(&[0; 32], 3)
        .into_iter()
        .map(|participant| FactoryParticipantKey {
            participant: participant.participant,
            pubkey_sec1: participant.pubkey_sec1,
        })
        .collect();
    let mut after = before;
    after.update_number += 1;
    after.state_root = after_root;
    after.content_root = retained.commitment().unwrap();
    after.outpoint_root = [0; 32];
    let mut plan = FactoryMultiAssetReducedRelease {
        operation: morph_core::FactoryTransitionOperation::ReducedRelease,
        before,
        after,
        members,
        signer_index: 0,
        old_state: f.plan.old_state.clone(),
        transaction_hash: [1; 32],
        carrier_capacity: CELL_CAPACITY,
        source: source.clone(),
        source_outpoints: points.clone(),
        retained: retained.clone(),
        factory_lock_script: f.factory_vault_lock.as_slice().to_vec(),
        type_scripts: Vec::new(),
        payouts: vec![payout.clone()],
        rights: vec![right],
        materialisation: None,
    };
    plan.old_state.tx_hash = source_state.hash().unpack();
    plan.old_state.index = 0;
    plan.set_locality_digest().unwrap();
    let phase_bytes = phase_context(&before_state);
    plan.encode_unsigned()
        .expect("reduced allocation and compact proof validate before adding phase context");
    let _unsigned_phase = plan.encode_phase_unsigned(&phase_bytes).unwrap();
    let after_base = plan.after.encode().unwrap();
    let after_data = phase_data(
        &after_base,
        after.update_number,
        after_root,
        before_state.phase(),
        as_hash(before_state.epoch_id()),
        before_state.certificate_sequence(),
        as_hash(before_state.opening_rights_root()),
    );
    let vault_point = OutPoint::new_builder()
        .tx_hash(points[0].tx_hash.pack())
        .index(points[0].index)
        .build();
    let fee_key = signing_key(8);
    let (fee, fee_lock, fee_deps) =
        create_fee_input(&mut f.template.context, &fee_key, 100_000_000_000);
    let draft = f.template.context.complete_tx(build_reduced_release_body(
        point(source_state, 0),
        vault_point,
        fee,
        CELL_CAPACITY,
        f.factory_state_lock.clone(),
        f.factory_type.clone(),
        after_data,
        retained.vaults[0].value.capacity().unwrap(),
        f.factory_vault_lock.clone(),
        payout.value.capacity().unwrap(),
        f.template.locks[0].clone(),
        100_000_000_000 - 5_000_000,
        fee_lock,
        fee_deps,
    ));
    plan.transaction_hash = draft.hash().unpack();
    let unsigned_phase = plan.encode_phase_unsigned(&phase_bytes).unwrap();
    let signing_digest = factory::FactoryReducedReleaseWitness::parse(&unsigned_phase)
        .unwrap()
        .signing_digest();
    let alice_signature = signature(&signing_key(1), &signing_digest);
    let frame = plan
        .encode_phase_authorized(&[alice_signature], &phase_bytes)
        .unwrap();
    let witness = WitnessArgs::new_builder()
        .output_type(Some(Bytes::from(frame)).pack())
        .build();
    let signed_operation = draft
        .as_advanced_builder()
        .set_witnesses(vec![witness.as_bytes().pack()])
        .build();
    sign_fee_input(signed_operation, 2, &fee_key)
}

// Assemble child outputs against the caller's resolved inputs and dependencies.

fn reduced_bob_child_transaction<C: BuildContext>(
    f: &mut FactoryFixture<C>,
    source_state: &TransactionView,
    rights_before: [u128; 3],
) -> (TransactionView, FactoryMultiAssetReducedRelease, u128) {
    let source = f.plan.source.clone();
    let points = f.plan.source_outpoints.clone();
    assert_eq!(source.vaults.len(), 1, "bounded child uses one CKB Vault");
    assert_eq!(source.vaults[0].asset, VaultAsset::Ckb);
    assert_eq!(points.len(), 1);
    let source_data = source_state.outputs_data().get(0).unwrap().raw_data();
    let before_state = factory::FactoryMultiAssetStateHeader::parse(&source_data).unwrap();
    assert!(matches!(
        before_state.phase(),
        factory::FACTORY_PHASE_RESOLVED
            | factory::FACTORY_PHASE_OPEN
            | factory::FACTORY_PHASE_CHALLENGING
    ));
    let before = before_state.fields();
    let before_rights = right_records(rights_before);
    let mut after_rights = before_rights.clone();
    let child_value = f.plan.children[0].recovery.manifest.vaults[0].value;
    let child_quantity = child_value.capacity().unwrap() as u128;
    assert!(child_quantity > 0 && child_quantity < rights_before[1]);
    after_rights[1].quantity = after_rights[1]
        .quantity
        .checked_sub(child_quantity)
        .expect("Bob's selected ReserveClaim covers the child allocation");
    let mut retained = source.clone();
    retained.vaults[0].value.reserve = retained.vaults[0]
        .value
        .reserve
        .checked_sub(child_value.reserve)
        .expect("child ReserveClaim is physically backed");
    retained.vaults[0].value.business_ckb = retained.vaults[0]
        .value
        .business_ckb
        .checked_sub(child_value.business_ckb)
        .expect("child business CKB is physically backed");
    let after_root = factory_right_sparse_root(&after_rights).unwrap();
    let bob = &before_rights[1].id;
    let right = FactoryReducedReleaseRight {
        before: factory_right_sparse_proof_compact(&before_rights, bob).unwrap(),
        after: factory_right_sparse_proof_compact(&after_rights, bob).unwrap(),
    };
    let members = factory_auth(&[0; 32], 3)
        .into_iter()
        .map(|participant| FactoryParticipantKey {
            participant: participant.participant,
            pubkey_sec1: participant.pubkey_sec1,
        })
        .collect();
    let mut after = before;
    after.update_number = before
        .update_number
        .checked_add(1)
        .expect("canonical revision has room");
    after.state_root = after_root;
    after.content_root = retained.commitment().unwrap();
    after.outpoint_root = [0; 32];
    let old_state = MultiAssetOutPoint {
        tx_hash: source_state.hash().unpack(),
        index: 0,
    };
    let mut plan = FactoryMultiAssetReducedRelease {
        operation: morph_core::FactoryTransitionOperation::ReducedChild,
        before,
        after,
        members,
        signer_index: 1,
        old_state,
        transaction_hash: [1; 32],
        carrier_capacity: CELL_CAPACITY,
        source: source.clone(),
        source_outpoints: points.clone(),
        retained: retained.clone(),
        factory_lock_script: f.factory_vault_lock.as_slice().to_vec(),
        type_scripts: Vec::new(),
        payouts: Vec::new(),
        rights: vec![right],
        materialisation: None,
    };
    let materialisation: FactoryMultiAssetMaterialisation =
        super::reduced::reduced_child_plan(f, &plan);
    plan.materialisation = Some(materialisation);
    let phase_bytes = phase_context(&before_state);
    plan.set_phase_locality_digest(&phase_bytes).unwrap();
    let after_base = plan.after.encode().unwrap();
    let after_data = phase_data(
        &after_base,
        plan.after.update_number,
        after_root,
        before_state.phase(),
        as_hash(before_state.epoch_id()),
        before_state.certificate_sequence(),
        as_hash(before_state.opening_rights_root()),
    );

    let fee_key = signing_key(8);
    let fee_capacity = 2 * CELL_CAPACITY + 5_000_000;
    let (fee, fee_lock, fee_deps) =
        create_fee_input(&mut f.template.context, &fee_key, fee_capacity);
    let builder = build_reduced_child_body(
        point(source_state, 0),
        &points,
        fee,
        CELL_CAPACITY,
        f.factory_state_lock.clone(),
        f.factory_type.clone(),
        &after_data,
        retained.vaults[0].value.capacity().unwrap(),
        f.factory_vault_lock.clone(),
        plan.materialisation.as_ref().unwrap(),
        &f.template.vault_types,
        CELL_CAPACITY,
        fee_lock,
        fee_deps,
    );
    let draft = f.template.context.complete_tx(builder.build());

    let mut child_materialisation = plan.materialisation.take().unwrap();
    let child_tx = super::child_parties(
        &mut child_materialisation,
        draft,
        &[signing_key(2), signing_key(9)],
    );
    plan.transaction_hash = child_tx.hash().unpack();
    plan.materialisation = Some(child_materialisation);
    let final_unsigned = plan.encode_phase_unsigned(&phase_bytes).unwrap();
    let final_after_data = phase_data(
        &plan.after.encode().unwrap(),
        plan.after.update_number,
        after_root,
        before_state.phase(),
        as_hash(before_state.epoch_id()),
        before_state.certificate_sequence(),
        as_hash(before_state.opening_rights_root()),
    );
    assert_eq!(
        final_after_data, after_data,
        "child private-exit delivery does not alter the parent State header"
    );
    let digest = factory::FactoryReducedReleaseWitness::parse(&final_unsigned)
        .unwrap()
        .signing_digest();
    let bob_signature = signature(&signing_key(2), &digest);
    let frame = plan
        .encode_phase_authorized(&[bob_signature], &phase_bytes)
        .unwrap();
    let operation_witness = WitnessArgs::new_builder()
        .output_type(Some(Bytes::from(frame)).pack())
        .build();
    let signed_operation = child_tx
        .as_advanced_builder()
        .set_witnesses(vec![operation_witness.as_bytes().pack()])
        .build();
    let signed_operation = sign_fee_input(signed_operation, 2, &fee_key);
    (signed_operation, plan, child_quantity)
}

fn signed_reduced_phase_transition(
    f: &mut FactoryFixture,
    source_state: &TransactionView,
    operation: morph_core::FactoryTransitionOperation,
    rights_before: [u128; 3],
) -> (TransactionView, Vec<u8>) {
    use morph_core::FactoryTransitionOperation as Op;

    assert!(matches!(
        operation,
        Op::ReducedRights | Op::ReducedDeposit | Op::FullCustody
    ));
    let source_data = source_state.outputs_data().get(0).unwrap().raw_data();
    let before_state = factory::FactoryMultiAssetStateHeader::parse(&source_data).unwrap();
    let before = before_state.fields();
    let source = f.plan.source.clone();
    let points = f.plan.source_outpoints.clone();
    assert_eq!(source.vaults.len(), 1);
    assert_eq!(source.vaults[0].asset, VaultAsset::Ckb);
    assert_eq!(points.len(), 1);

    const DELTA: u64 = 1_000_000_000; // 10 CKB
    let before_rights = right_records(rights_before);
    let mut after_rights = before_rights.clone();
    let mut retained = source.clone();
    let mut payouts = Vec::new();
    match operation {
        Op::ReducedRights => {
            after_rights[0].quantity = after_rights[0].quantity.checked_sub(DELTA as u128).unwrap();
        }
        Op::ReducedDeposit => {
            after_rights[0].quantity = after_rights[0].quantity.checked_add(DELTA as u128).unwrap();
            retained.vaults[0].value.business_ckb = retained.vaults[0]
                .value
                .business_ckb
                .checked_add(DELTA)
                .unwrap();
        }
        Op::FullCustody => {
            const RESERVE: u64 = 10_000_000_000; // 100 CKB payout reserve
            retained.vaults[0].value.reserve = retained.vaults[0]
                .value
                .reserve
                .checked_sub(RESERVE)
                .unwrap();
            retained.vaults[0].value.business_ckb = retained.vaults[0]
                .value
                .business_ckb
                .checked_sub(DELTA)
                .unwrap();
            payouts.push(FactoryReducedReleasePayout {
                asset: VaultAsset::Ckb,
                value: MultiAssetValue {
                    reserve: RESERVE,
                    business_ckb: DELTA,
                    amount: 0,
                },
                lock_script: f.template.locks[0].as_slice().to_vec(),
                output_index: 2,
            });
        }
        _ => unreachable!(),
    }
    let after_root = if operation == Op::FullCustody {
        before.state_root
    } else {
        factory_right_sparse_root(&after_rights).unwrap()
    };
    let rights = if operation == Op::FullCustody {
        Vec::new()
    } else {
        let owner = &before_rights[0].id;
        vec![FactoryReducedReleaseRight {
            before: factory_right_sparse_proof_compact(&before_rights, owner).unwrap(),
            after: factory_right_sparse_proof_compact(&after_rights, owner).unwrap(),
        }]
    };
    let members = factory_auth(&[0; 32], 3)
        .into_iter()
        .map(|participant| FactoryParticipantKey {
            participant: participant.participant,
            pubkey_sec1: participant.pubkey_sec1,
        })
        .collect();
    let mut after = before;
    after.update_number = before.update_number.checked_add(1).unwrap();
    after.state_root = after_root;
    after.content_root = retained.commitment().unwrap();
    after.outpoint_root = if operation.moves_custody() {
        [0; 32]
    } else {
        before.outpoint_root
    };
    let mut plan = FactoryMultiAssetReducedRelease {
        operation,
        before,
        after,
        members,
        signer_index: 0,
        old_state: MultiAssetOutPoint {
            tx_hash: source_state.hash().unpack(),
            index: 0,
        },
        transaction_hash: [1; 32],
        carrier_capacity: CELL_CAPACITY,
        source: source.clone(),
        source_outpoints: points.clone(),
        retained: retained.clone(),
        factory_lock_script: f.factory_vault_lock.as_slice().to_vec(),
        type_scripts: Vec::new(),
        payouts,
        rights,
        materialisation: None,
    };
    let phase_bytes = phase_context(&before_state);
    plan.set_phase_locality_digest(&phase_bytes).unwrap();
    let after_data = phase_data(
        &plan.after.encode().unwrap(),
        plan.after.update_number,
        after_root,
        before_state.phase(),
        as_hash(before_state.epoch_id()),
        before_state.certificate_sequence(),
        as_hash(before_state.opening_rights_root()),
    );

    let fee_key = signing_key(8);
    let fee_capacity = CELL_CAPACITY
        + if operation == Op::ReducedDeposit {
            DELTA
        } else {
            0
        }
        + 5_000_000;
    let (fee_point, fee_lock, fee_deps) =
        create_fee_input(&mut f.template.context, &fee_key, fee_capacity);
    let mut builder = TransactionBuilder::default().input(
        CellInput::new_builder()
            .previous_output(point(source_state, 0))
            .build(),
    );
    if operation.moves_custody() {
        for source_point in &points {
            builder = builder.input(
                CellInput::new_builder()
                    .previous_output(
                        OutPoint::new_builder()
                            .tx_hash(source_point.tx_hash.pack())
                            .index(source_point.index)
                            .build(),
                    )
                    .build(),
            );
        }
    }
    let fee_input_index = if operation.moves_custody() { 2 } else { 1 };
    builder = builder
        .input(CellInput::new_builder().previous_output(fee_point).build())
        .output(state_cell(
            CELL_CAPACITY,
            &f.factory_state_lock,
            &f.factory_type,
        ))
        .output_data(Bytes::from(after_data).pack());
    if operation.moves_custody() {
        builder = builder
            .output(
                CellOutput::new_builder()
                    .capacity(retained.vaults[0].value.capacity().unwrap())
                    .lock(f.factory_vault_lock.clone())
                    .build(),
            )
            .output_data(Bytes::new().pack());
    }
    for payout in &plan.payouts {
        builder = builder
            .output(
                CellOutput::new_builder()
                    .capacity(payout.value.capacity().unwrap())
                    .lock(Script::from_slice(&payout.lock_script).unwrap())
                    .build(),
            )
            .output_data(Bytes::new().pack());
    }
    builder = builder
        .output(
            CellOutput::new_builder()
                .capacity(CELL_CAPACITY)
                .lock(fee_lock)
                .build(),
        )
        .output_data(Bytes::new().pack())
        .cell_deps(fee_deps)
        .witness(Bytes::new());
    let draft = f.template.context.complete_tx(builder.build());
    plan.transaction_hash = draft.hash().unpack();
    let unsigned = plan.encode_phase_unsigned(&phase_bytes).unwrap();
    let view = factory::FactoryReducedReleaseWitness::parse(&unsigned).unwrap();
    view.validate_transition().unwrap();
    let digest = view.signing_digest();
    let signatures: Vec<_> = if operation == Op::FullCustody {
        (1..=3)
            .map(|member| signature(&signing_key(member), &digest))
            .collect()
    } else {
        vec![signature(&signing_key(1), &digest)]
    };
    let frame = plan
        .encode_phase_authorized(&signatures, &phase_bytes)
        .unwrap();
    factory::FactoryReducedReleaseWitness::parse(&frame)
        .unwrap()
        .verify()
        .expect("complete operation proof and participant signatures validate before VM gate");
    let tx = draft
        .as_advanced_builder()
        .set_witnesses(vec![
            WitnessArgs::new_builder()
                .output_type(Some(Bytes::from(frame.clone())).pack())
                .build()
                .as_bytes()
                .pack(),
        ])
        .build();
    (sign_fee_input(tx, fee_input_index, &fee_key), frame)
}

fn activate_retained_factory<C: BuildContext>(
    f: &mut FactoryFixture<C>,
    released: &TransactionView,
    epoch: [u8; 32],
    sequence: u64,
    opening_root: [u8; 32],
) -> TransactionView {
    let released_data = released.outputs_data().get(0).unwrap().raw_data();
    let released_header = factory::FactoryMultiAssetStateHeader::parse(&released_data).unwrap();
    let retained = f.plan.source.clone();
    let points = vec![MultiAssetOutPoint {
        tx_hash: released.hash().unpack(),
        index: 1,
    }];
    let mut fields = released_header.fields();
    fields.update_number += 1;
    fields.outpoint_root = multi_asset_outpoint_commitment(&retained, &points).unwrap();
    let base = fields.encode().unwrap();
    let data = factory::FactoryMultiAssetStateHeader::parse(&base)
        .unwrap()
        .phase_fields(
            factory::FACTORY_PHASE_RESOLVED,
            &epoch,
            sequence,
            &opening_root,
        )
        .unwrap();
    let fee_key = signing_key(8);
    let (fee, fee_lock, fee_deps) =
        create_fee_input(&mut f.template.context, &fee_key, 100_000_000_000);
    let retained_point = point(released, 1);
    let tx = f.template.context.complete_tx(
        TransactionBuilder::default()
            .input(
                CellInput::new_builder()
                    .previous_output(point(released, 0))
                    .build(),
            )
            .input(CellInput::new_builder().previous_output(fee).build())
            .cell_dep(CellDep::new_builder().out_point(retained_point).build())
            .output(state_cell(
                CELL_CAPACITY,
                &f.factory_state_lock,
                &f.factory_type,
            ))
            .output_data(Bytes::from(data).pack())
            .output(
                CellOutput::new_builder()
                    .capacity(100_000_000_000 - 5_000_000)
                    .lock(fee_lock)
                    .build(),
            )
            .output_data(Bytes::new().pack())
            .cell_deps(fee_deps)
            .witness(fs_witness(
                factory::FACTORY_STATE_WITNESS_ACTIVATE,
                &retained,
                &points,
                &[],
            ))
            .build(),
    );
    let tx = sign_fee_input(tx, 1, &fee_key);
    if let Some(cycles) = f.template.context.verify_candidate(&tx, MAX_CYCLES) {
        log_vm_metrics(
            &f.template.context,
            "retained Factory activation",
            &tx,
            cycles,
            None,
        );
    }
    materialise(&mut f.template.context, &tx);
    f.plan.source = retained;
    f.plan.source_outpoints = points;
    f.header = fields;
    tx
}

fn verify_reduced_authorization(tx: &TransactionView, label: &str) {
    let witness = tx.witnesses().get(0).expect("Factory witness").raw_data();
    let args = WitnessArgs::from_slice(&witness).expect("WitnessArgs");
    let raw = args
        .output_type()
        .to_opt()
        .expect("Reduced output_type")
        .raw_data();
    factory::FactoryReducedReleaseWitness::parse(&raw)
        .expect("well-formed reduced witness")
        .verify()
        .unwrap_or_else(|error| {
            panic!("{label} is correctly signed and structurally valid: {error:?}")
        });
}

fn signed_metadata_update(f: &mut FactoryFixture, source: &TransactionView) -> TransactionView {
    let old_data = source.outputs_data().get(0).unwrap().raw_data();
    let old = factory::FactoryMultiAssetStateHeader::parse(&old_data).unwrap();
    let after_data = phase_data(
        &old_data,
        old.update_number().checked_add(1).unwrap(),
        as_hash(old.state_root()),
        old.phase(),
        as_hash(old.epoch_id()),
        old.certificate_sequence(),
        as_hash(old.opening_rights_root()),
    );
    let draft = f.template.context.complete_tx(
        TransactionBuilder::default()
            .input(
                CellInput::new_builder()
                    .previous_output(point(source, 0))
                    .build(),
            )
            .output(state_cell(
                CELL_CAPACITY,
                &f.factory_state_lock,
                &f.factory_type,
            ))
            .output_data(Bytes::from(after_data.clone()).pack())
            .witness(Bytes::new())
            .build(),
    );
    let after = factory::FactoryMultiAssetStateHeader::parse(&after_data).unwrap();
    let digest = after.update_signing_digest(&draft.hash().unpack()).unwrap();
    let witness = fs_witness(
        factory::FACTORY_STATE_WITNESS_UPDATE,
        &f.plan.source,
        &f.plan.source_outpoints,
        &factory_auth(&digest, 3),
    );
    let args = WitnessArgs::from_slice(&witness).unwrap();
    after
        .verify_update_signatures(
            &draft.hash().unpack(),
            factory::FactoryMultiAssetStateWitness::parse(
                &args.input_type().to_opt().unwrap().raw_data(),
            )
            .unwrap()
            .signatures()
            .unwrap(),
        )
        .expect("MORPHFS N-of-N signatures authenticate the exact metadata transaction");
    draft
        .as_advanced_builder()
        .set_witnesses(vec![witness.pack()])
        .build()
}

fn activation_attempt(f: &mut FactoryFixture, source: &TransactionView) -> TransactionView {
    let old_data = source.outputs_data().get(0).unwrap().raw_data();
    let old = factory::FactoryMultiAssetStateHeader::parse(&old_data).unwrap();
    assert!(old.vaults_are_bound());
    let after_data = phase_data(
        &old_data,
        old.update_number().checked_add(1).unwrap(),
        as_hash(old.state_root()),
        old.phase(),
        as_hash(old.epoch_id()),
        old.certificate_sequence(),
        as_hash(old.opening_rights_root()),
    );
    let witness = fs_witness(
        factory::FACTORY_STATE_WITNESS_ACTIVATE,
        &f.plan.source,
        &f.plan.source_outpoints,
        &[],
    );
    phase_tx(f, source, &after_data, &witness, 0)
}

fn terminal_materialisation_transaction(
    f: &mut FactoryFixture,
    source_state: &TransactionView,
) -> (TransactionView, Vec<u8>, FactoryMultiAssetMaterialisation) {
    let mut plan = f.plan.clone();
    assert!(
        plan.retained.is_none(),
        "terminal MORPHFM consumes the Factory"
    );
    plan.source = f.plan.source.clone();
    plan.source_outpoints = f.plan.source_outpoints.clone();
    plan.old_state = MultiAssetOutPoint {
        tx_hash: source_state.hash().unpack(),
        index: 0,
    };
    plan.transaction_hash = [1; 32];
    plan.factory_carrier_capacity = CELL_CAPACITY;
    plan.external_carrier_contribution = (plan.children.len() as u64)
        .checked_mul(CELL_CAPACITY)
        .unwrap();
    plan.carrier_refund_lock = f.template.locks[0].as_slice().to_vec();
    assert_eq!(
        plan.source.vaults.len(),
        1,
        "bounded terminal candidate uses one Vault"
    );
    assert_eq!(
        plan.children.len(),
        1,
        "bounded terminal candidate uses one child"
    );
    assert_eq!(plan.source.vaults[0].asset, VaultAsset::Ckb);
    let total = plan.source.vaults[0].value;
    let member_payout = MultiAssetValue {
        reserve: total.reserve / 2,
        business_ckb: total.business_ckb / 2,
        amount: total.amount / 2,
    };
    let child = &mut plan.children[0].recovery;
    child.manifest.vaults[0].value = total;
    child.settlement.payouts[0].values = [member_payout, member_payout];
    child.state.header.settlement_descriptor_commitment = child.settlement.commitment().unwrap();

    let state_input = CellInput::new_builder()
        .previous_output(point(source_state, 0))
        .build();
    let mut child_output_index = 1u32;
    for child in &mut plan.children {
        child.state_output_index = child_output_index;
        let anchor = super::derived_funding_anchor(&state_input, child_output_index as u64);
        let mut args = anchor.to_vec();
        args.extend_from_slice(f.factory_type.calc_script_hash().as_slice());
        args.extend_from_slice(&f.template.since.to_le_bytes());
        let state_type = super::deploy_contract(&mut f.template.context, "morph-state-type", args);
        let state_lock = super::deploy_contract(
            &mut f.template.context,
            "morph-state-lock",
            state_type.calc_script_hash().as_slice().to_vec(),
        );
        let vault_args = morph_script_common::multi_asset::encode_multi_asset_vault_args(
            &anchor,
            f.template.since,
            &state_type.calc_script_hash().unpack(),
            &state_lock.calc_script_hash().unpack(),
        )
        .unwrap();
        let vault_lock = super::deploy_contract(
            &mut f.template.context,
            "morph-vault-lock",
            vault_args.to_vec(),
        );
        let recovery = &mut child.recovery;
        recovery.scripts.state_type = state_type.as_slice().to_vec();
        recovery.scripts.state_lock = state_lock.as_slice().to_vec();
        recovery.scripts.vault_lock = vault_lock.as_slice().to_vec();
        recovery.state.header.funding_anchor = anchor;
        recovery.state.header.channel_id = blake2b256(&[&anchor]);
        for entry in &mut recovery.manifest.vaults {
            entry.lock_hash = vault_lock.calc_script_hash().unpack();
        }
        recovery.state.vault_content_set_root = recovery.manifest.commitment().unwrap();
        recovery.outpoints = (0..recovery.manifest.vaults.len())
            .map(|i| MultiAssetOutPoint {
                tx_hash: [1; 32],
                index: child_output_index + 1 + i as u32,
            })
            .collect();
        child_output_index += 1 + recovery.manifest.vaults.len() as u32;
    }

    let fee_key = signing_key(8);
    let fee_capacity = plan
        .external_carrier_contribution
        .checked_add(5_000_000)
        .unwrap();
    let (fee_point, _fee_lock, fee_deps) =
        create_fee_input(&mut f.template.context, &fee_key, fee_capacity);
    let mut builder = TransactionBuilder::default().input(state_input);
    for source_point in &plan.source_outpoints {
        builder = builder.input(
            CellInput::new_builder()
                .previous_output(
                    OutPoint::new_builder()
                        .tx_hash(source_point.tx_hash.pack())
                        .index(source_point.index)
                        .build(),
                )
                .build(),
        );
    }
    builder = builder
        .input(CellInput::new_builder().previous_output(fee_point).build())
        .output(
            CellOutput::new_builder()
                .capacity(plan.factory_carrier_capacity)
                .lock(Script::from_slice(&plan.carrier_refund_lock).unwrap())
                .build(),
        )
        .output_data(Bytes::new().pack());
    for child in &plan.children {
        let recovery = &child.recovery;
        let state_type = Script::from_slice(&recovery.scripts.state_type).unwrap();
        let state_lock = Script::from_slice(&recovery.scripts.state_lock).unwrap();
        let vault_lock = Script::from_slice(&recovery.scripts.vault_lock).unwrap();
        let mut creation = recovery.state.clone();
        creation.header.phase = Phase::Active;
        creation.header.state_number = 0;
        creation.vault_outpoint_set_root = [0; 32];
        builder = builder
            .output(state_cell(
                recovery.state_carrier_capacity,
                &state_lock,
                &state_type,
            ))
            .output_data(Bytes::from(creation.encode().unwrap().to_vec()).pack());
        builder = super::manifest_outputs(
            builder,
            &recovery.manifest,
            &vault_lock,
            &f.template.vault_types,
        );
    }
    builder = builder.cell_deps(fee_deps).witness(Bytes::new());
    let draft = f.template.context.complete_tx(builder.build());
    let transaction = super::child_parties(&mut plan, draft, &[signing_key(2), signing_key(9)]);
    plan.transaction_hash = transaction.hash().unpack();
    let digest = plan.signing_digest().unwrap();
    let witness = plan
        .encode_witness(&plan.participants_commitment, &factory_auth(&digest, f.n))
        .expect("terminal MORPHFM has fresh complete N-of-N authorization");
    let parsed = factory::FactoryMaterialisationWitness::parse(&witness).unwrap();
    parsed
        .verify()
        .expect("valid terminal and private-exit authorizations");
    let witnessed = transaction
        .as_advanced_builder()
        .set_witnesses(vec![
            WitnessArgs::new_builder()
                .output_type(Some(Bytes::from(witness.clone())).pack())
                .build()
                .as_bytes()
                .pack(),
        ])
        .build();
    let fee_index = 1 + plan.source_outpoints.len();
    let signed = sign_fee_input(witnessed, fee_index, &fee_key);
    (signed, witness, plan)
}

#[ignore = "requires build-contracts"]
#[test]
fn factory_adjudication_vm_phase_gates_cooperative_terminal_materialisation() {
    let duration = 20;
    let (mut f, activated, manifest, points, opening_rights) = bound_terminal_fixture(duration);

    // The RESOLVED terminal transaction is fully conserved, carrier-funded,
    // child-authorized, and signed by every Factory participant.
    let (resolved_terminal, resolved_frame, resolved_plan) =
        terminal_materialisation_transaction(&mut f, &activated);
    let resolved_witness = factory::FactoryMaterialisationWitness::parse(&resolved_frame).unwrap();
    resolved_witness.verify().unwrap();
    let activated_hash: [u8; 32] = activated.hash().unpack();
    let terminal_hash: [u8; 32] = resolved_terminal.hash().unpack();
    assert_eq!(resolved_plan.old_state.tx_hash, activated_hash);
    assert_eq!(resolved_plan.transaction_hash, terminal_hash);
    assert!(
        resolved_plan
            .encode_witness(
                &resolved_plan.participants_commitment,
                &factory_auth(&resolved_plan.signing_digest().unwrap(), 2),
            )
            .is_err(),
        "two member approvals cannot authorize this three-member redistribution"
    );
    let terminal_cycles = f
        .template
        .context
        .verify_tx(&resolved_terminal, MAX_CYCLES)
        .expect("RESOLVED cooperative terminal MORPHFM positive control");
    log_vm_metrics(
        &f.template.context,
        "N-of-N terminal MORPHFM (RESOLVED)",
        &resolved_terminal,
        terminal_cycles,
        Some(resolved_frame.len()),
    );

    // Produce a well-formed terminal body with only Alice and Bob's valid
    // signatures. The contract itself must reject it because Charlie did not
    // authorize this exact redistribution.
    let mut partial_frame = resolved_frame.clone();
    let intent_len = u32::from_le_bytes(partial_frame[12..16].try_into().unwrap()) as usize;
    let charlie_signature = 24 + intent_len + 4 + 2 * (32 + 33);
    partial_frame[charlie_signature..charlie_signature + 64].fill(0);
    let partial_witness = factory::FactoryMaterialisationWitness::parse(&partial_frame).unwrap();
    assert!(partial_witness.verify().is_err());
    let partial_terminal = resolved_terminal
        .as_advanced_builder()
        .set_witnesses(vec![
            WitnessArgs::new_builder()
                .output_type(Some(Bytes::from(partial_frame)).pack())
                .build()
                .as_bytes()
                .pack(),
        ])
        .build();
    let partial_terminal = sign_fee_input(
        partial_terminal,
        1 + resolved_plan.source_outpoints.len(),
        &signing_key(8),
    );
    assert!(
        f.template
            .context
            .verify_tx(&partial_terminal, MAX_CYCLES)
            .is_err(),
        "terminal redistribution without Charlie's consent is rejected in the VM"
    );

    let (open, epoch) = opened(
        &mut f,
        &activated,
        &manifest,
        &points,
        &opening_rights,
        duration,
    );
    let (open_terminal, open_frame, _) = terminal_materialisation_transaction(&mut f, &open);
    let open_witness = factory::FactoryMaterialisationWitness::parse(&open_frame).unwrap();
    open_witness
        .verify()
        .expect("OPEN candidate has fresh N-of-N signatures");
    rejects(&f.template.context, &open_terminal, &[69]);

    // Prior resolved approvals are valid for their original body only. Replaying
    // that witness against OPEN changes both the consumed State point and tx hash.
    let replayed_old = open_terminal
        .as_advanced_builder()
        .set_witnesses(vec![
            WitnessArgs::new_builder()
                .output_type(Some(Bytes::from(resolved_frame.clone())).pack())
                .build()
                .as_bytes()
                .pack(),
        ])
        .build();
    let replayed_old = sign_fee_input(
        replayed_old,
        1 + resolved_plan.source_outpoints.len(),
        &signing_key(8),
    );
    rejects(&f.template.context, &replayed_old, &[69]);

    // A correctly signed off-chain certificate is a distinct witness domain and
    // cannot be parsed or substituted as MORPHFM authorization.
    let open_data = open.outputs_data().get(0).unwrap().raw_data();
    let open_header = factory::FactoryMultiAssetStateHeader::parse(&open_data).unwrap();
    let certificate = cert_frame(
        &f,
        &open,
        &manifest,
        &points,
        &opening_rights,
        duration,
        1,
        epoch,
        factory::FACTORY_ADJUDICATION_PUBLISH,
    );
    let parsed_certificate = factory::FactoryAdjudicationWitness::parse(&certificate).unwrap();
    let certificate_digest = parsed_certificate
        .certificate_digest(
            &open_header,
            &epoch,
            1,
            f.factory_type.calc_script_hash().as_slice(),
        )
        .unwrap();
    parsed_certificate
        .verify_certificate_signatures(&certificate_digest, open_header.participants_commitment())
        .unwrap();
    assert!(factory::FactoryMaterialisationWitness::parse(&certificate).is_err());
    let certificate_replay = open_terminal
        .as_advanced_builder()
        .set_witnesses(vec![
            WitnessArgs::new_builder()
                .output_type(Some(Bytes::from(certificate)).pack())
                .build()
                .as_bytes()
                .pack(),
        ])
        .build();
    let certificate_replay = sign_fee_input(
        certificate_replay,
        1 + resolved_plan.source_outpoints.len(),
        &signing_key(8),
    );
    rejects(&f.template.context, &certificate_replay, &[69]);

    let (rights1, root1) = claims([250_000_000_000, 350_000_000_000, 300_000_000_000]);
    let challenged = publish(
        &mut f,
        &open,
        &manifest,
        &points,
        &rights1,
        root1,
        duration,
        1,
        epoch,
        factory::FACTORY_ADJUDICATION_PUBLISH,
    );
    let (challenge_terminal, challenge_frame, _) =
        terminal_materialisation_transaction(&mut f, &challenged);
    factory::FactoryMaterialisationWitness::parse(&challenge_frame)
        .unwrap()
        .verify()
        .expect("CHALLENGING candidate has fresh N-of-N signatures");
    rejects(&f.template.context, &challenge_terminal, &[69]);
}

#[ignore = "requires build-contracts"]
#[test]
fn factory_adjudication_vm_accepts_open_fallback_certificate_correction_and_maturity() {
    let duration = 20;
    let (mut f, activated, manifest, points, opening_rights) = bound_fixture(duration);
    let (open, epoch) = opened(
        &mut f,
        &activated,
        &manifest,
        &points,
        &opening_rights,
        duration,
    );
    let mut fixtures = vec![
        ("root_funding", f.root.clone()),
        ("activation", activated.clone()),
        ("epoch_opening", open.clone()),
    ];
    let open_data = open.outputs_data().get(0).unwrap().raw_data();
    let open_header = factory::FactoryMultiAssetStateHeader::parse(&open_data).unwrap();
    assert_eq!(open_header.update_number(), 1);

    // A fully signed MORPHFS metadata update is still forbidden while OPEN.
    let mut metadata_fields = open_header.fields();
    metadata_fields.update_number += 1;
    let metadata_base = metadata_fields.encode().unwrap();
    let metadata_data = factory::FactoryMultiAssetStateHeader::parse(&metadata_base)
        .unwrap()
        .phase_fields(
            factory::FACTORY_PHASE_OPEN,
            &epoch,
            0,
            &as_hash(open_header.opening_rights_root()),
        )
        .unwrap();
    let metadata_draft = f.template.context.complete_tx(
        TransactionBuilder::default()
            .input(
                CellInput::new_builder()
                    .previous_output(point(&open, 0))
                    .build(),
            )
            .output(state_cell(
                CELL_CAPACITY,
                &f.factory_state_lock,
                &f.factory_type,
            ))
            .output_data(Bytes::from(metadata_data.clone()).pack())
            .witness(Bytes::new())
            .build(),
    );
    let metadata_header = factory::FactoryMultiAssetStateHeader::parse(&metadata_data).unwrap();
    let metadata_digest = metadata_header
        .update_signing_digest(&metadata_draft.hash().unpack())
        .unwrap();
    let metadata_witness = fs_witness(
        factory::FACTORY_STATE_WITNESS_UPDATE,
        &f.plan.source,
        &f.plan.source_outpoints,
        &factory_auth(&metadata_digest, 3),
    );
    let metadata_args = WitnessArgs::from_slice(&metadata_witness).unwrap();
    let metadata_input_type = metadata_args.input_type().to_opt().unwrap().raw_data();
    let metadata_signatures =
        factory::FactoryMultiAssetStateWitness::parse(&metadata_input_type).unwrap();
    metadata_header
        .verify_update_signatures(
            &metadata_draft.hash().unpack(),
            metadata_signatures.signatures().unwrap(),
        )
        .expect("metadata signatures are valid for this exact OPEN transaction");
    let metadata_tx = metadata_draft
        .as_advanced_builder()
        .set_witnesses(vec![metadata_witness.pack()])
        .build();
    rejects(&f.template.context, &metadata_tx, &[69]);

    // Fallback is permissionless and uses only the authenticated opening data.
    let fallback_data = phase_data(
        &open_data,
        open_header.update_number() + 1,
        as_hash(open_header.opening_rights_root()),
        factory::FACTORY_PHASE_CHALLENGING,
        epoch,
        0,
        as_hash(open_header.opening_rights_root()),
    );
    let fallback_frame = frame(
        factory::FACTORY_ADJUDICATION_FALLBACK,
        point(&open, 0).as_slice(),
        duration,
        &manifest,
        &points,
        &opening_rights,
        false,
    );
    let fallback = phase_tx(&mut f, &open, &fallback_data, &fallback_frame, 0);
    let fallback_cycles = f
        .template
        .context
        .verify_tx(&fallback, MAX_CYCLES)
        .expect("permissionless opening-allocation fallback");
    log_vm_metrics(
        &f.template.context,
        "opening-allocation fallback",
        &fallback,
        fallback_cycles,
        Some(fallback_frame.len()),
    );
    fixtures.push(("opening_fallback", fallback.clone()));

    let wrong_policy_frame = frame(
        factory::FACTORY_ADJUDICATION_FALLBACK,
        point(&open, 0).as_slice(),
        duration + 1,
        &manifest,
        &points,
        &opening_rights,
        false,
    );
    let wrong_policy = phase_tx(&mut f, &open, &fallback_data, &wrong_policy_frame, 0);
    rejects(&f.template.context, &wrong_policy, &[69]);

    let opening_root = as_hash(open_header.opening_rights_root());
    let opening_allocation_challenge = phase_data(
        &open_data,
        open_header.update_number() + 1,
        opening_root,
        factory::FACTORY_PHASE_CHALLENGING,
        epoch,
        1,
        opening_root,
    );

    // The signatures below are valid for the wrong deployment hash and must
    // fail only when checked against this Factory Type's deployment identity.
    let mut wrong_deployment_frame = frame(
        factory::FACTORY_ADJUDICATION_PUBLISH,
        point(&open, 0).as_slice(),
        duration,
        &manifest,
        &points,
        &opening_rights,
        true,
    );
    let wrong_deployment_view =
        factory::FactoryAdjudicationWitness::parse(&wrong_deployment_frame).unwrap();
    let wrong_deployment_hash = [0xA5; 32];
    let wrong_deployment_digest = wrong_deployment_view
        .certificate_digest(&open_header, &epoch, 1, &wrong_deployment_hash)
        .unwrap();
    sign_frame(&mut wrong_deployment_frame, &wrong_deployment_digest);
    let wrong_deployment_view =
        factory::FactoryAdjudicationWitness::parse(&wrong_deployment_frame).unwrap();
    wrong_deployment_view
        .verify_certificate_signatures(
            &wrong_deployment_digest,
            open_header.participants_commitment(),
        )
        .expect("N-of-N certificate signatures authenticate the wrong deployment context");
    let wrong_deployment = phase_tx(
        &mut f,
        &open,
        &opening_allocation_challenge,
        &wrong_deployment_frame,
        0,
    );
    rejects(&f.template.context, &wrong_deployment, &[24]);

    // Change only the participant identities in a properly signed witness.
    // The ECDSA signatures remain valid, while roster membership must fail.
    let mut wrong_membership_frame = cert_frame(
        &f,
        &open,
        &manifest,
        &points,
        &opening_rights,
        duration,
        1,
        epoch,
        factory::FACTORY_ADJUDICATION_PUBLISH,
    );
    let signature_start = factory::FACTORY_ADJUDICATION_HEADER_LEN
        + manifest.len()
        + points.len()
        + opening_rights.len();
    wrong_membership_frame[signature_start + morph_script_common::FACTORY_SIGNATURE_HEADER_LEN
        ..signature_start + morph_script_common::FACTORY_SIGNATURE_HEADER_LEN + 32]
        .fill(0);
    let wrong_membership_view =
        factory::FactoryAdjudicationWitness::parse(&wrong_membership_frame).unwrap();
    let right_deployment_digest = wrong_membership_view
        .certificate_digest(
            &open_header,
            &epoch,
            1,
            f.factory_type.calc_script_hash().as_slice(),
        )
        .unwrap();
    morph_script_common::verify_factory_signatures_for_digest(
        &right_deployment_digest,
        wrong_membership_view.signatures().unwrap(),
    )
    .expect("mutated member labels retain valid ECDSA signatures");
    let wrong_membership = phase_tx(
        &mut f,
        &open,
        &opening_allocation_challenge,
        &wrong_membership_frame,
        0,
    );
    rejects(&f.template.context, &wrong_membership, &[23]);

    let mut invalid_signature_frame = cert_frame(
        &f,
        &open,
        &manifest,
        &points,
        &opening_rights,
        duration,
        1,
        epoch,
        factory::FACTORY_ADJUDICATION_PUBLISH,
    );
    let signature_start = factory::FACTORY_ADJUDICATION_HEADER_LEN
        + manifest.len()
        + points.len()
        + opening_rights.len()
        + morph_script_common::FACTORY_SIGNATURE_HEADER_LEN
        + 3 * (32 + 33);
    invalid_signature_frame[signature_start] ^= 1;
    let invalid_signature = phase_tx(
        &mut f,
        &open,
        &opening_allocation_challenge,
        &invalid_signature_frame,
        0,
    );
    rejects(&f.template.context, &invalid_signature, &[24]);

    // A complete, correctly signed allocation over the backing ceiling is
    // rejected for capacity backing, not because its certificate is invalid.
    let (excessive_rights, excessive_root) =
        claims([350_000_000_000, 350_000_000_000, 300_000_000_000]);
    let excessive_frame = cert_frame(
        &f,
        &open,
        &manifest,
        &points,
        &excessive_rights,
        duration,
        1,
        epoch,
        factory::FACTORY_ADJUDICATION_PUBLISH,
    );
    let excessive_view = factory::FactoryAdjudicationWitness::parse(&excessive_frame).unwrap();
    let excessive_digest = excessive_view
        .certificate_digest(
            &open_header,
            &epoch,
            1,
            f.factory_type.calc_script_hash().as_slice(),
        )
        .unwrap();
    excessive_view
        .verify_certificate_signatures(&excessive_digest, open_header.participants_commitment())
        .expect("over-backed allocation still has valid N-of-N signatures");
    let excessive_data = phase_data(
        &open_data,
        open_header.update_number() + 1,
        excessive_root,
        factory::FACTORY_PHASE_CHALLENGING,
        epoch,
        1,
        opening_root,
    );
    let excessive = phase_tx(&mut f, &open, &excessive_data, &excessive_frame, 0);
    rejects(&f.template.context, &excessive, &[65]);

    // Zero-fee adjudication and Vault consumption are forbidden even when the
    // State transition itself is otherwise valid.
    let no_fee = phase_tx_with_fee(&mut f, &open, &fallback_data, &fallback_frame, 0, 0);
    rejects(&f.template.context, &no_fee, &[53]);

    // The fee wallet will not authorize change redirection or amount changes.
    let mut diverted_outputs: Vec<_> = fallback.outputs().into_iter().collect();
    diverted_outputs[1] = diverted_outputs[1]
        .clone()
        .as_builder()
        .lock(f.template.locks[0].clone())
        .build();
    let diverted = fallback
        .as_advanced_builder()
        .set_outputs(diverted_outputs)
        .build();
    assert!(
        f.template.context.verify_tx(&diverted, MAX_CYCLES).is_err(),
        "unauthorized change lock is bound by the wallet's sighash-all signature"
    );
    let mut changed_outputs: Vec<_> = fallback.outputs().into_iter().collect();
    changed_outputs[1] = changed_outputs[1]
        .clone()
        .as_builder()
        .capacity(99_994_999_999)
        .build();
    let changed_fee = fallback
        .as_advanced_builder()
        .set_outputs(changed_outputs)
        .build();
    assert!(
        f.template
            .context
            .verify_tx(&changed_fee, MAX_CYCLES)
            .is_err(),
        "incorrect fee change invalidates the wallet signature"
    );

    let mut invalid_fee_witnesses: Vec<_> = fallback.witnesses().into_iter().collect();
    let mut fee_args = WitnessArgs::from_slice(&invalid_fee_witnesses[1].raw_data()).unwrap();
    let mut bad_lock = fee_args.lock().to_opt().unwrap().raw_data().to_vec();
    bad_lock[0] ^= 1;
    fee_args = fee_args
        .as_builder()
        .lock(Some(Bytes::from(bad_lock)).pack())
        .build();
    invalid_fee_witnesses[1] = fee_args.as_bytes().pack();
    let unauthorized_fee = fallback
        .as_advanced_builder()
        .set_witnesses(invalid_fee_witnesses)
        .build();
    assert!(
        f.template
            .context
            .verify_tx(&unauthorized_fee, MAX_CYCLES)
            .is_err(),
        "fee input requires its authenticated wallet key"
    );

    let mut carrier_outputs: Vec<_> = fallback.outputs().into_iter().collect();
    carrier_outputs[0] = carrier_outputs[0]
        .clone()
        .as_builder()
        .capacity(CELL_CAPACITY - 1)
        .build();
    let carrier_diversion = fallback
        .as_advanced_builder()
        .set_outputs(carrier_outputs)
        .build();
    let carrier_diversion = sign_fee_input(carrier_diversion, 1, &signing_key(8));
    rejects(&f.template.context, &carrier_diversion, &[69]);

    let vault_point = OutPoint::new_builder()
        .tx_hash(f.plan.source_outpoints[0].tx_hash.pack())
        .index(f.plan.source_outpoints[0].index)
        .build();
    let mut vault_spend_inputs: Vec<_> = fallback.inputs().into_iter().collect();
    vault_spend_inputs.push(
        CellInput::new_builder()
            .previous_output(vault_point)
            .build(),
    );
    let mut vault_spend_outputs: Vec<_> = fallback.outputs().into_iter().collect();
    vault_spend_outputs.push(
        CellOutput::new_builder()
            .capacity(f.plan.source.vaults[0].value.capacity().unwrap())
            .lock(f.factory_vault_lock.clone())
            .build(),
    );
    let mut vault_spend_data: Vec<_> = fallback.outputs_data().into_iter().collect();
    vault_spend_data.push(Bytes::new().pack());
    let vault_spend = f.template.context.complete_tx(
        fallback
            .as_advanced_builder()
            .set_inputs(vault_spend_inputs)
            .set_outputs(vault_spend_outputs)
            .set_outputs_data(vault_spend_data)
            .build(),
    );
    let vault_spend = sign_fee_input(vault_spend, 1, &signing_key(8));
    assert!(
        f.template
            .context
            .verify_tx(&vault_spend, MAX_CYCLES)
            .is_err(),
        "matching the Vault value on output must not make a Vault input valid during adjudication"
    );

    // MORPHFR v3 carries a structurally valid OPEN context and a valid Alice
    // signature; the Factory Type must reject it for phase alone.
    let forbidden_release =
        reduced_alice_transaction(&mut f, &open, [300_000_000_000; 3], 200_000_000_000);
    verify_reduced_authorization(&forbidden_release, "OPEN ReducedRelease");
    rejects(&f.template.context, &forbidden_release, &[69]);

    assert_eq!(open_header.phase(), factory::FACTORY_PHASE_OPEN);
    assert!(open_header.vaults_are_bound());
    let open_activation = activation_attempt(&mut f, &open);
    rejects(&f.template.context, &open_activation, &[69]);
    let open_rights = [300_000_000_000; 3];
    for operation in [
        morph_core::FactoryTransitionOperation::ReducedRights,
        morph_core::FactoryTransitionOperation::ReducedDeposit,
        morph_core::FactoryTransitionOperation::FullCustody,
    ] {
        let (attempt, _) = signed_reduced_phase_transition(&mut f, &open, operation, open_rights);
        verify_reduced_authorization(&attempt, "OPEN reduced operation");
        rejects(&f.template.context, &attempt, &[69]);
    }
    let (open_child, _, _) = reduced_bob_child_transaction(&mut f, &open, open_rights);
    verify_reduced_authorization(&open_child, "OPEN ReducedChild");
    rejects(&f.template.context, &open_child, &[69]);

    // Pre-sign the higher certificate before the older one is published.
    let (rights1, root1) = claims([250_000_000_000, 350_000_000_000, 300_000_000_000]);
    let (rights2, root2) = claims([200_000_000_000, 400_000_000_000, 300_000_000_000]);
    let mut presigned_correction = cert_frame(
        &f,
        &open,
        &manifest,
        &points,
        &rights2,
        duration,
        2,
        epoch,
        factory::FACTORY_ADJUDICATION_CORRECT,
    );
    let presigned = factory::FactoryAdjudicationWitness::parse(&presigned_correction).unwrap();
    let presigned_digest = presigned
        .certificate_digest(
            &open_header,
            &epoch,
            2,
            f.factory_type.calc_script_hash().as_slice(),
        )
        .unwrap();
    presigned
        .verify_certificate_signatures(&presigned_digest, open_header.participants_commitment())
        .expect("sequence-two correction is fully authorized before sequence one");
    let challenged1 = publish(
        &mut f,
        &open,
        &manifest,
        &points,
        &rights1,
        root1,
        duration,
        1,
        epoch,
        factory::FACTORY_ADJUDICATION_PUBLISH,
    );
    fixtures.push(("certificate_sequence_1", challenged1.clone()));

    let challenged1_data = challenged1.outputs_data().get(0).unwrap().raw_data();
    let challenged1_header =
        factory::FactoryMultiAssetStateHeader::parse(&challenged1_data).unwrap();
    assert_eq!(
        challenged1_header.phase(),
        factory::FACTORY_PHASE_CHALLENGING
    );
    assert!(challenged1_header.vaults_are_bound());
    let challenge_activation = activation_attempt(&mut f, &challenged1);
    rejects(&f.template.context, &challenge_activation, &[69]);
    let challenge_rights = [250_000_000_000, 350_000_000_000, 300_000_000_000];
    let challenge_metadata = signed_metadata_update(&mut f, &challenged1);
    rejects(&f.template.context, &challenge_metadata, &[69]);
    let challenge_release =
        reduced_alice_transaction(&mut f, &challenged1, challenge_rights, 20_000_000_000);
    verify_reduced_authorization(&challenge_release, "CHALLENGING ReducedRelease");
    rejects(&f.template.context, &challenge_release, &[69]);
    for operation in [
        morph_core::FactoryTransitionOperation::ReducedRights,
        morph_core::FactoryTransitionOperation::ReducedDeposit,
        morph_core::FactoryTransitionOperation::FullCustody,
    ] {
        let (attempt, _) =
            signed_reduced_phase_transition(&mut f, &challenged1, operation, challenge_rights);
        verify_reduced_authorization(&attempt, "CHALLENGING reduced operation");
        rejects(&f.template.context, &attempt, &[69]);
    }
    let (challenge_child, _, _) =
        reduced_bob_child_transaction(&mut f, &challenged1, challenge_rights);
    verify_reduced_authorization(&challenge_child, "CHALLENGING ReducedChild");
    rejects(&f.template.context, &challenge_child, &[69]);
    let equal_sequence_data = phase_data(
        &challenged1_data,
        challenged1_header.update_number() + 1,
        root2,
        factory::FACTORY_PHASE_CHALLENGING,
        epoch,
        1,
        as_hash(challenged1_header.opening_rights_root()),
    );
    let equal_sequence_frame = cert_frame(
        &f,
        &challenged1,
        &manifest,
        &points,
        &rights2,
        duration,
        1,
        epoch,
        factory::FACTORY_ADJUDICATION_CORRECT,
    );
    let equal_sequence = phase_tx(
        &mut f,
        &challenged1,
        &equal_sequence_data,
        &equal_sequence_frame,
        0,
    );
    rejects(&f.template.context, &equal_sequence, &[69]);

    // Rebase only the consumed State OutPoint; the same sequence-two
    // signatures authorize correction without another signing round.
    presigned_correction[28..64].copy_from_slice(point(&challenged1, 0).as_slice());
    let correction_data = phase_data(
        &challenged1_data,
        challenged1_header.update_number() + 1,
        root2,
        factory::FACTORY_PHASE_CHALLENGING,
        epoch,
        2,
        as_hash(challenged1_header.opening_rights_root()),
    );
    let correction = phase_tx(
        &mut f,
        &challenged1,
        &correction_data,
        &presigned_correction,
        0,
    );
    let correction_cycles = f
        .template
        .context
        .verify_tx(&correction, MAX_CYCLES)
        .expect("higher certificate corrects without new participant signatures");
    log_vm_metrics(
        &f.template.context,
        "higher-state correction",
        &correction,
        correction_cycles,
        Some(presigned_correction.len()),
    );
    materialise(&mut f.template.context, &correction);
    let challenged2 = correction;
    fixtures.push(("certificate_correction_sequence_2", challenged2.clone()));

    let old_data = challenged2.outputs_data().get(0).unwrap().raw_data();
    let old = factory::FactoryMultiAssetStateHeader::parse(&old_data).unwrap();
    let resolved_data = phase_data(
        &old_data,
        old.update_number() + 1,
        root2,
        factory::FACTORY_PHASE_RESOLVED,
        epoch,
        2,
        as_hash(old.opening_rights_root()),
    );
    let mature_frame = frame(
        factory::FACTORY_ADJUDICATION_MATURE,
        point(&challenged2, 0).as_slice(),
        duration,
        &manifest,
        &points,
        &rights2,
        false,
    );
    let premature = phase_tx(&mut f, &challenged2, &resolved_data, &mature_frame, 0);
    rejects(&f.template.context, &premature, &[16]);
    let absolute_since = phase_tx(
        &mut f,
        &challenged2,
        &resolved_data,
        &mature_frame,
        duration,
    );
    rejects(&f.template.context, &absolute_since, &[16]);
    let mature = phase_tx(
        &mut f,
        &challenged2,
        &resolved_data,
        &mature_frame,
        relative_since(duration),
    );
    let maturity_cycles = f
        .template
        .context
        .verify_tx(&mature, MAX_CYCLES)
        .expect("permissionless resolution at maturity");
    log_vm_metrics(
        &f.template.context,
        "maturity",
        &mature,
        maturity_cycles,
        Some(mature_frame.len()),
    );
    materialise(&mut f.template.context, &mature);
    fixtures.push(("maturity", mature.clone()));

    // Positive controls: each custody/rights lane is executable again from RESOLVED.
    let resolved_rights = [200_000_000_000, 400_000_000_000, 300_000_000_000];
    let resolved_metadata = signed_metadata_update(&mut f, &mature);
    f.template
        .context
        .verify_tx(&resolved_metadata, MAX_CYCLES)
        .expect("RESOLVED MORPHFS update with unchanged selected root");
    for operation in [
        morph_core::FactoryTransitionOperation::ReducedRights,
        morph_core::FactoryTransitionOperation::ReducedDeposit,
        morph_core::FactoryTransitionOperation::FullCustody,
    ] {
        let (control, _) =
            signed_reduced_phase_transition(&mut f, &mature, operation, resolved_rights);
        f.template
            .context
            .verify_tx(&control, MAX_CYCLES)
            .unwrap_or_else(|error| panic!("RESOLVED {operation:?} positive control: {error:?}"));
    }

    // A correctly authenticated resolved MORPHFS update still cannot replace
    // the selected rights root without explicitly opening another epoch.
    let mature_data = mature.outputs_data().get(0).unwrap().raw_data();
    let mature_header = factory::FactoryMultiAssetStateHeader::parse(&mature_data).unwrap();
    let mut metadata_fields = mature_header.fields();
    metadata_fields.update_number += 1;
    metadata_fields.state_root = opening_root;
    let metadata_data =
        factory::FactoryMultiAssetStateHeader::parse(&metadata_fields.encode().unwrap())
            .unwrap()
            .phase_fields(
                factory::FACTORY_PHASE_RESOLVED,
                &epoch,
                mature_header.certificate_sequence(),
                &as_hash(mature_header.opening_rights_root()),
            )
            .unwrap();
    let metadata_draft = f.template.context.complete_tx(
        TransactionBuilder::default()
            .input(
                CellInput::new_builder()
                    .previous_output(point(&mature, 0))
                    .build(),
            )
            .output(state_cell(
                CELL_CAPACITY,
                &f.factory_state_lock,
                &f.factory_type,
            ))
            .output_data(Bytes::from(metadata_data.clone()).pack())
            .witness(Bytes::new())
            .build(),
    );
    let metadata_header = factory::FactoryMultiAssetStateHeader::parse(&metadata_data).unwrap();
    let metadata_digest = metadata_header
        .update_signing_digest(&metadata_draft.hash().unpack())
        .unwrap();
    let metadata_witness = fs_witness(
        factory::FACTORY_STATE_WITNESS_UPDATE,
        &f.plan.source,
        &f.plan.source_outpoints,
        &factory_auth(&metadata_digest, 3),
    );
    let metadata_args = WitnessArgs::from_slice(&metadata_witness).unwrap();
    let metadata_input_type = metadata_args.input_type().to_opt().unwrap().raw_data();
    let metadata_signatures =
        factory::FactoryMultiAssetStateWitness::parse(&metadata_input_type).unwrap();
    metadata_header
        .verify_update_signatures(
            &metadata_draft.hash().unpack(),
            metadata_signatures.signatures().unwrap(),
        )
        .expect("resolved metadata update is validly signed for its exact transaction");
    let metadata_update = metadata_draft
        .as_advanced_builder()
        .set_witnesses(vec![metadata_witness.pack()])
        .build();
    rejects(&f.template.context, &metadata_update, &[69]);

    let rights_after_alice = right_records([0, 400_000_000_000, 300_000_000_000]);
    let rights_after_alice_raw = encode_right_records(&rights_after_alice);
    let rights_after_alice_root = factory_right_sparse_root(&rights_after_alice).unwrap();
    let withdrawal = reduced_alice_transaction(
        &mut f,
        &mature,
        [200_000_000_000, 400_000_000_000, 300_000_000_000],
        200_000_000_000,
    );
    let withdrawal_cycles = f
        .template
        .context
        .verify_tx(&withdrawal, MAX_CYCLES)
        .expect("Alice's 2,000 CKB localized claim");
    log_vm_metrics(
        &f.template.context,
        "Alice 2,000 CKB ReducedRelease",
        &withdrawal,
        withdrawal_cycles,
        None,
    );
    materialise(&mut f.template.context, &withdrawal);
    fixtures.push(("alice_reduced_release", withdrawal.clone()));
    let retained = f.plan.source.clone();
    let mut retained_after_alice = retained.clone();
    retained_after_alice.vaults[0].value.reserve -= 10_000_000_000;
    retained_after_alice.vaults[0].value.business_ckb -= 190_000_000_000;
    let withdrawal_outputs_data = withdrawal.outputs_data();
    let withdrawal_state_data = withdrawal_outputs_data.get(0).unwrap().raw_data();
    let withdrawal_header =
        factory::FactoryMultiAssetStateHeader::parse(&withdrawal_state_data).unwrap();
    assert_eq!(withdrawal_header.phase(), factory::FACTORY_PHASE_RESOLVED);
    assert_eq!(withdrawal_header.state_root(), rights_after_alice_root);
    assert_eq!(
        withdrawal_header.content_root(),
        retained_after_alice.commitment().unwrap()
    );
    assert_eq!(withdrawal_header.outpoint_root(), [0; 32]);
    let retained_output_capacity: u64 = withdrawal.outputs().get(1).unwrap().capacity().unpack();
    assert_eq!(
        retained_output_capacity,
        retained_after_alice.vaults[0].value.capacity().unwrap()
    );
    assert_eq!(rights_after_alice[1].quantity, 400_000_000_000);
    assert_eq!(rights_after_alice[2].quantity, 300_000_000_000);
    assert_eq!(
        morph_script_common::factory_rights_sparse_root(&rights_after_alice_raw).unwrap(),
        rights_after_alice_root
    );
    eprintln!(
        "Factory retained custody after Alice: vault_capacity_shannons={} reserve_shannons={} business_ckb_shannons={} selected_rights_root={}",
        retained_after_alice.vaults[0].value.capacity().unwrap(),
        retained_after_alice.vaults[0].value.reserve,
        retained_after_alice.vaults[0].value.business_ckb,
        hex::encode(rights_after_alice_root),
    );

    f.plan.source = retained_after_alice.clone();
    let retained_state = activate_retained_factory(
        &mut f,
        &withdrawal,
        epoch,
        2,
        as_hash(open_header.opening_rights_root()),
    );
    fixtures.push(("retained_factory_activation", retained_state.clone()));
    let retained_outputs_data = retained_state.outputs_data();
    let retained_state_data = retained_outputs_data.get(0).unwrap().raw_data();
    let retained_header =
        factory::FactoryMultiAssetStateHeader::parse(&retained_state_data).unwrap();
    assert_eq!(
        retained_header.update_number(),
        withdrawal_header.update_number() + 1
    );
    assert_eq!(
        retained_header.content_root(),
        retained_after_alice.commitment().unwrap()
    );
    assert_eq!(
        retained_header.outpoint_root(),
        multi_asset_outpoint_commitment(&retained_after_alice, &f.plan.source_outpoints).unwrap()
    );

    // Bob moves a bounded portion of his selected 4,000 CKB claim into an
    // actual child using the selected sparse root and the existing recovery
    // package. The child amount comes from its checked complete manifest.
    let (bob_child, bob_plan, child_quantity) = reduced_bob_child_transaction(
        &mut f,
        &retained_state,
        [0, 400_000_000_000, 300_000_000_000],
    );
    let bob_child_cycles = f
        .template
        .context
        .verify_tx(&bob_child, MAX_CYCLES)
        .expect("Bob's selected-rights ReducedChild transaction");
    let bob_child_frame =
        WitnessArgs::from_slice(&bob_child.witnesses().get(0).unwrap().raw_data())
            .unwrap()
            .output_type()
            .to_opt()
            .unwrap()
            .raw_data();
    log_vm_metrics(
        &f.template.context,
        "Bob selected-rights ReducedChild",
        &bob_child,
        bob_child_cycles,
        Some(bob_child_frame.len()),
    );
    let bob_child_state_data = bob_child.outputs_data().get(0).unwrap().raw_data();
    let bob_child_header =
        factory::FactoryMultiAssetStateHeader::parse(&bob_child_state_data).unwrap();
    let rights_after_bob = right_records([0, 400_000_000_000 - child_quantity, 300_000_000_000]);
    let rights_after_bob_raw = encode_right_records(&rights_after_bob);
    let rights_after_bob_root = factory_right_sparse_root(&rights_after_bob).unwrap();
    assert_eq!(bob_child_header.state_root(), rights_after_bob_root);
    assert_eq!(
        rights_after_bob[1].quantity,
        400_000_000_000 - child_quantity
    );
    assert_eq!(rights_after_bob[2].quantity, 300_000_000_000);
    assert_eq!(
        morph_script_common::factory_rights_sparse_root(&rights_after_bob_raw).unwrap(),
        rights_after_bob_root
    );
    let child_materialisation = bob_plan.materialisation.as_ref().unwrap();
    let child = &child_materialisation.children[0];
    let child_state_capacity: u64 = bob_child
        .outputs()
        .get(child.state_output_index as usize)
        .unwrap()
        .capacity()
        .unpack();
    let child_vault_capacity: u64 = bob_child
        .outputs()
        .get(child.state_output_index as usize + 1)
        .unwrap()
        .capacity()
        .unpack();
    assert_eq!(child_state_capacity, child.recovery.state_carrier_capacity);
    assert_eq!(
        child_vault_capacity,
        child.recovery.manifest.vaults[0].value.capacity().unwrap()
    );
    assert_eq!(
        child.recovery.state.header.participants_commitment,
        participants_commitment(2, &[&pubkey(&signing_key(2)), &pubkey(&signing_key(9))])
    );
    fixtures.push(("bob_reduced_child", bob_child.clone()));

    // Exercise Morph's real child activation, private-exit publication and
    // settlement path before reactivating the parent's retained Vault.
    f.materialisation = bob_child.clone();
    f.plan = child_materialisation.clone();
    let (child_activation, child_publication, child_exit) = verify_child_private_exit(&mut f);
    fixtures.push(("child_activation", child_activation));
    fixtures.push(("child_exit_publication", child_publication));
    fixtures.push(("child_recovery", child_exit));

    let retained_after_bob = bob_plan.retained.clone();
    assert_eq!(
        retained_after_bob.vaults[0].value.capacity().unwrap()
            + child.recovery.manifest.vaults[0].value.capacity().unwrap(),
        retained_after_alice.vaults[0].value.capacity().unwrap()
    );
    eprintln!(
        "Factory retained custody after Bob child: vault_capacity_shannons={} reserve_shannons={} business_ckb_shannons={} bob_remaining_shannons={} charlie_remaining_shannons={} child_capacity_shannons={}",
        retained_after_bob.vaults[0].value.capacity().unwrap(),
        retained_after_bob.vaults[0].value.reserve,
        retained_after_bob.vaults[0].value.business_ckb,
        rights_after_bob[1].quantity,
        rights_after_bob[2].quantity,
        child_quantity,
    );

    // Custody-changing ReducedChild leaves an unbound retained State. Rebind
    // its actual Vault OutPoint before opening the next explicitly authorized
    // epoch; the fixed roster still includes Alice at zero rights.
    f.plan.source = retained_after_bob.clone();
    let retained_state_after_bob = activate_retained_factory(
        &mut f,
        &bob_child,
        epoch,
        2,
        as_hash(open_header.opening_rights_root()),
    );
    fixtures.push((
        "retained_factory_activation_after_bob",
        retained_state_after_bob.clone(),
    ));
    let retained_after_bob_state_data = retained_state_after_bob
        .outputs_data()
        .get(0)
        .unwrap()
        .raw_data();
    let retained_after_bob_header =
        factory::FactoryMultiAssetStateHeader::parse(&retained_after_bob_state_data).unwrap();
    assert_eq!(
        retained_after_bob_header.update_number(),
        bob_child_header.update_number() + 1
    );
    assert_eq!(
        retained_after_bob_header.state_root(),
        rights_after_bob_root
    );
    assert_eq!(
        retained_after_bob_header.content_root(),
        retained_after_bob.commitment().unwrap()
    );
    assert_eq!(
        retained_after_bob_header.outpoint_root(),
        multi_asset_outpoint_commitment(&retained_after_bob, &f.plan.source_outpoints).unwrap()
    );

    // The successor epoch uses the post-withdrawal, post-child Vault and rights.
    let retained_manifest = retained_after_bob.encode().unwrap();
    let mut retained_points = Vec::new();
    for p in &f.plan.source_outpoints {
        retained_points.extend_from_slice(&p.tx_hash);
        retained_points.extend_from_slice(&p.index.to_le_bytes());
    }
    let rights_after_bob_raw = encode_right_records(&rights_after_bob);
    let (open2, epoch2) = opened(
        &mut f,
        &retained_state_after_bob,
        &retained_manifest,
        &retained_points,
        &rights_after_bob_raw,
        duration,
    );
    fixtures.push(("successor_epoch_opening", open2.clone()));
    let open2_state_data = open2.outputs_data().get(0).unwrap().raw_data();
    let open2_header = factory::FactoryMultiAssetStateHeader::parse(&open2_state_data).unwrap();
    assert_eq!(
        open2_header.update_number(),
        retained_after_bob_header.update_number() + 1
    );
    assert_ne!(epoch, epoch2);
    assert_eq!(
        open2_header.content_root(),
        retained_after_bob.commitment().unwrap()
    );
    assert_eq!(open2_header.state_root(), rights_after_bob_root);

    // A correctly signed epoch-one sequence-three certificate against current
    // custody is still unusable after the successor opening consumes its State.
    let old_certificate = cert_frame(
        &f,
        &retained_state_after_bob,
        &retained_manifest,
        &retained_points,
        &rights_after_bob_raw,
        duration,
        3,
        epoch,
        factory::FACTORY_ADJUDICATION_PUBLISH,
    );
    let old_certificate_view =
        factory::FactoryAdjudicationWitness::parse(&old_certificate).unwrap();
    old_certificate_view
        .verify_certificate_signatures(
            &old_certificate_view
                .certificate_digest(
                    &retained_after_bob_header,
                    &epoch,
                    3,
                    f.factory_type.calc_script_hash().as_slice(),
                )
                .unwrap(),
            retained_after_bob_header.participants_commitment(),
        )
        .expect("old-epoch certificate signatures are independently valid");
    let replay_data = phase_data(
        &open2.outputs_data().get(0).unwrap().raw_data(),
        open2_header.update_number() + 1,
        rights_after_bob_root,
        factory::FACTORY_PHASE_CHALLENGING,
        epoch2,
        3,
        rights_after_bob_root,
    );
    let mut replay_frame = old_certificate.clone();
    replay_frame[28..64].copy_from_slice(point(&open2, 0).as_slice());
    let replay = phase_tx(&mut f, &open2, &replay_data, &replay_frame, 0);
    rejects(&f.template.context, &replay, &[24]);

    let fallback2_data = phase_data(
        &open2.outputs_data().get(0).unwrap().raw_data(),
        open2_header.update_number() + 1,
        rights_after_bob_root,
        factory::FACTORY_PHASE_CHALLENGING,
        epoch2,
        0,
        rights_after_bob_root,
    );
    let conflicting_fallback_data = phase_data(
        &open2.outputs_data().get(0).unwrap().raw_data(),
        open2_header.update_number() + 1,
        rights_after_bob_root,
        factory::FACTORY_PHASE_CHALLENGING,
        epoch,
        0,
        rights_after_bob_root,
    );
    let fallback2_frame = frame(
        factory::FACTORY_ADJUDICATION_FALLBACK,
        point(&open2, 0).as_slice(),
        duration,
        &retained_manifest,
        &retained_points,
        &rights_after_bob_raw,
        false,
    );
    let conflicting_fallback = phase_tx(
        &mut f,
        &open2,
        &conflicting_fallback_data,
        &fallback2_frame,
        0,
    );
    rejects(&f.template.context, &conflicting_fallback, &[69]);
    let fallback2 = phase_tx(&mut f, &open2, &fallback2_data, &fallback2_frame, 0);
    let fallback2_cycles = f
        .template
        .context
        .verify_tx(&fallback2, MAX_CYCLES)
        .expect("second-epoch fallback needs no participant signatures");
    log_vm_metrics(
        &f.template.context,
        "successor-epoch fallback",
        &fallback2,
        fallback2_cycles,
        Some(fallback2_frame.len()),
    );
    assert_eq!(
        factory::FactoryMultiAssetStateHeader::parse(
            &fallback2.outputs_data().get(0).unwrap().raw_data(),
        )
        .unwrap()
        .update_number(),
        open2_header.update_number() + 1
    );
    fixtures.push(("successor_opening_fallback", fallback2.clone()));
    for (label, tx) in &fixtures {
        let (decoded, fee) = resolved_validation::verify_resolved(tx.data().as_slice(), |point| {
            f.template.context.get_cell(point)
        })
        .unwrap_or_else(|error| panic!("{label}: independent resolved validation: {error}"));
        assert_eq!(
            decoded.hash(),
            tx.hash(),
            "{label}: packed transaction hash"
        );
        eprintln!("Independent resolved validation {label}: fee_shannons={fee}");
    }
    export_transactions(&fixtures);
}

// Construct only the sequential positive lifecycle. Fallback/adversarial
// alternatives remain in the existing VM tests; they cannot be appended to a
// single live-cell history because they compete for the same source State.
pub(super) fn produce_wo_morph_08c(seed: u64, supplied: Option<SeedContext>) -> serde_json::Value {
    let duration = 20;
    let (mut f, activated, manifest, points, opening_rights) =
        bound_fixture_with_context(OfflineContext::new(seed, supplied), duration, true);
    let (open, epoch) = opened(
        &mut f,
        &activated,
        &manifest,
        &points,
        &opening_rights,
        duration,
    );
    let open_data = open.outputs_data().get(0).unwrap().raw_data();
    let open_header = factory::FactoryMultiAssetStateHeader::parse(&open_data).unwrap();
    let opening_root = as_hash(open_header.opening_rights_root());

    // The later certificate is signed BEFORE publication of the older one.
    // Only its source-State field is rebased for correction; no new member
    // signature is obtained after the sequence-one transaction is constructed.
    let (rights1, root1) = claims([250_000_000_000, 350_000_000_000, 300_000_000_000]);
    let (rights2, root2) = claims([200_000_000_000, 400_000_000_000, 300_000_000_000]);
    let mut correction_frame = cert_frame(
        &f,
        &open,
        &manifest,
        &points,
        &rights2,
        duration,
        2,
        epoch,
        factory::FACTORY_ADJUDICATION_CORRECT,
    );
    let presigned = factory::FactoryAdjudicationWitness::parse(&correction_frame).unwrap();
    let digest = presigned
        .certificate_digest(
            &open_header,
            &epoch,
            2,
            f.factory_type.calc_script_hash().as_slice(),
        )
        .unwrap();
    presigned
        .verify_certificate_signatures(&digest, open_header.participants_commitment())
        .unwrap();
    let old = publish(
        &mut f,
        &open,
        &manifest,
        &points,
        &rights1,
        root1,
        duration,
        1,
        epoch,
        factory::FACTORY_ADJUDICATION_PUBLISH,
    );
    let old_data = old.outputs_data().get(0).unwrap().raw_data();
    let old_header = factory::FactoryMultiAssetStateHeader::parse(&old_data).unwrap();
    correction_frame[28..64].copy_from_slice(point(&old, 0).as_slice());
    let corrected_data = phase_data(
        &old_data,
        old_header.update_number() + 1,
        root2,
        factory::FACTORY_PHASE_CHALLENGING,
        epoch,
        2,
        opening_root,
    );
    let corrected = phase_tx(&mut f, &old, &corrected_data, &correction_frame, 0);
    materialise(&mut f.template.context, &corrected);
    let corrected_header = factory::FactoryMultiAssetStateHeader::parse(&corrected_data).unwrap();
    let mature_data = phase_data(
        &corrected_data,
        corrected_header.update_number() + 1,
        root2,
        factory::FACTORY_PHASE_RESOLVED,
        epoch,
        2,
        opening_root,
    );
    let mature_frame = frame(
        factory::FACTORY_ADJUDICATION_MATURE,
        point(&corrected, 0).as_slice(),
        duration,
        &manifest,
        &points,
        &rights2,
        false,
    );
    let mature = phase_tx(
        &mut f,
        &corrected,
        &mature_data,
        &mature_frame,
        relative_since(duration),
    );
    materialise(&mut f.template.context, &mature);

    let alice = reduced_alice_transaction(
        &mut f,
        &mature,
        [200_000_000_000, 400_000_000_000, 300_000_000_000],
        200_000_000_000,
    );
    materialise(&mut f.template.context, &alice);
    f.plan.source.vaults[0].value.reserve -= 10_000_000_000;
    f.plan.source.vaults[0].value.business_ckb -= 190_000_000_000;
    let retained = activate_retained_factory(&mut f, &alice, epoch, 2, opening_root);
    let (bob, bob_plan, child_quantity) =
        reduced_bob_child_transaction(&mut f, &retained, [0, 400_000_000_000, 300_000_000_000]);
    let child_plan = bob_plan.materialisation.as_ref().unwrap().clone();
    assert_eq!(child_plan.children.len(), 1);
    assert_eq!(
        bob_plan.retained.vaults[0].value.capacity().unwrap()
            + child_plan.children[0].recovery.manifest.vaults[0]
                .value
                .capacity()
                .unwrap(),
        f.plan.source.vaults[0].value.capacity().unwrap()
    );
    f.materialisation = bob.clone();
    f.plan = child_plan;
    let (child_activation, child_publication, child_recovery) =
        verify_child_private_exit_with_fees(&mut f, true);
    f.plan.source = bob_plan.retained.clone();
    let retained_after_bob = activate_retained_factory(&mut f, &bob, epoch, 2, opening_root);
    let retained_manifest = f.plan.source.encode().unwrap();
    let mut retained_points = Vec::new();
    for p in &f.plan.source_outpoints {
        retained_points.extend_from_slice(OutPoint::new(p.tx_hash.pack(), p.index).as_slice());
    }
    let (remaining_rights, remaining_root) =
        claims([0, 400_000_000_000 - child_quantity, 300_000_000_000]);
    let (successor, successor_epoch) = opened(
        &mut f,
        &retained_after_bob,
        &retained_manifest,
        &retained_points,
        &remaining_rights,
        duration,
    );
    assert_ne!(epoch, successor_epoch);
    let successor_data = successor.outputs_data().get(0).unwrap().raw_data();
    let successor_header = factory::FactoryMultiAssetStateHeader::parse(&successor_data).unwrap();
    assert_eq!(successor_header.state_root(), remaining_root);
    assert_eq!(successor_header.certificate_sequence(), 0);

    // Each fee expectation is independent of the serialized transaction.
    let txs = vec![
        ("root_funding", f.root.clone(), 5_000_000u64),
        ("activation", activated, 10_000),
        ("epoch_opening", open, 5_000_000),
        ("certificate_sequence_1", old, 5_000_000),
        ("certificate_correction_sequence_2", corrected, 5_000_000),
        ("maturity", mature, 5_000_000),
        ("alice_reduced_release", alice, 5_000_000),
        ("retained_factory_activation", retained, 5_000_000),
        ("bob_reduced_child", bob, 5_000_000),
        ("child_activation", child_activation, 5_000_000),
        ("child_exit_publication", child_publication, 5_000_000),
        ("child_recovery", child_recovery, 5_000_000),
        (
            "retained_factory_activation_after_bob",
            retained_after_bob,
            5_000_000,
        ),
        ("successor_epoch_opening", successor, 5_000_000),
    ];
    let mut context = f.template.context.seed_context();
    let required_points: std::collections::HashSet<_> = txs
        .iter()
        .flat_map(|(_, tx, _)| {
            tx.inputs()
                .into_iter()
                .map(|input| input.previous_output())
                .chain(tx.cell_deps().into_iter().map(|dep| dep.out_point()))
        })
        .collect();
    let required_seed_ordinals: Vec<_> = context
        .cells
        .iter()
        .enumerate()
        .filter_map(|(ordinal, entry)| {
            required_points
                .contains(&entry.decode().0)
                .then_some(ordinal)
        })
        .collect();
    for ordinal in &required_seed_ordinals {
        context.cells[*ordinal].required_by_lifecycle = true;
    }
    // Reconstruct a NEW verifier from external cells ONLY. Do not transfer the
    // constructor's archive or use its dependency completer to repair a bundle.
    let mut vm = Context::default();
    let mut ledger = resolved_validation::LifecycleCells::default();
    for entry in &context.cells {
        let (point, output, data) = entry.decode();
        match entry.kind.as_str() {
            "funding" => ledger
                .insert_funding(point.clone(), output.clone(), data.clone())
                .unwrap(),
            "code" => ledger
                .insert_dependency(point.clone(), output.clone(), data.clone())
                .unwrap(),
            _ => panic!("unknown seed kind"),
        }
        vm.create_cell_with_out_point(point, output, data);
    }
    let mut transactions = Vec::new();
    for (name, tx, expected_fee) in txs {
        let bytes = tx.data();
        let decoded = ledger
            .apply(bytes.as_slice(), expected_fee)
            .unwrap_or_else(|error| {
                panic!("{name}: serialized live-cell verification failed: {error}")
            });
        assert_eq!(decoded.hash(), tx.hash());
        let cycles = vm
            .verify_tx(&decoded, 70_000_000)
            .unwrap_or_else(|error| panic!("{name}: independent CKB-VM replay failed: {error:?}"));
        materialise(&mut vm, &decoded);
        transactions.push(serde_json::json!({
            "name": name,
            "raw_transaction_hash": format!("0x{}", hex::encode(decoded.hash().as_slice())),
            "packed_transaction_hex": format!("0x{}", hex::encode(bytes.as_slice())),
            "transaction_bytes": bytes.as_slice().len(),
            "expected_fee_shannons": expected_fee.to_string(),
            "vm_cycles": cycles,
        }));
    }
    serde_json::json!({
        "schema": "morph.wo_morph_08c.offline_lifecycle.v1",
        "provenance": "Constructed from explicit synthetic seed cells; sequential live-cell and independent CKB-VM replay; not native or broadcastable.",
        "context": context,
        "required_seed_ordinals": required_seed_ordinals,
        "transactions": transactions,
    })
}
