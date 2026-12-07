use k256::ecdsa::SigningKey;
// Research-only raw transaction bodies. Authorization and dependency resolution
// are separate: callers must reconstruct all commitments and sign fresh bodies.
use ckb_types::{
    bytes::Bytes,
    core::{TransactionBuilder, TransactionView},
    packed::{CellDep, CellInput, CellOutput, OutPoint, Script, WitnessArgs},
    prelude::*,
};
use morph_core::{FactoryMultiAssetMaterialisation, MultiAssetManifest, MultiAssetOutPoint, Phase};

fn state_cell(capacity: u64, lock: &Script, ty: &Script) -> CellOutput {
    CellOutput::new_builder()
        .capacity(capacity)
        .lock(lock.clone())
        .type_(Some(ty.clone()).pack())
        .build()
}
fn manifest_outputs(
    mut tx: TransactionBuilder,
    manifest: &MultiAssetManifest,
    lock: &Script,
    types: &[Option<Script>],
) -> TransactionBuilder {
    for (vault, ty) in manifest.vaults.iter().zip(types) {
        let data = if ty.is_some() {
            Bytes::copy_from_slice(&vault.value.amount.to_le_bytes())
        } else {
            Bytes::new()
        };
        tx = tx
            .output(
                CellOutput::new_builder()
                    .capacity(vault.value.capacity().unwrap())
                    .lock(lock.clone())
                    .type_(ty.clone().pack())
                    .build(),
            )
            .output_data(data.pack());
    }
    tx
}
pub fn build_phase_transaction(
    state_point: ckb_types::packed::OutPoint,
    state_lock: Script,
    state_type: Script,
    fee: ckb_types::packed::OutPoint,
    fee_lock: Script,
    fee_deps: Vec<CellDep>,
    state_capacity: u64,
    fee_capacity: u64,
    data: &[u8],
    frame: &[u8],
    since: u64,
    fee_shannons: u64,
) -> TransactionView {
    TransactionBuilder::default()
        .input(
            CellInput::new_builder()
                .previous_output(state_point)
                .since(ckb_types::packed::Uint64::from(since))
                .build(),
        )
        .input(CellInput::new_builder().previous_output(fee).build())
        .output(state_cell(state_capacity, &state_lock, &state_type))
        .output_data(Bytes::copy_from_slice(data).pack())
        .output(
            CellOutput::new_builder()
                .capacity(
                    fee_capacity
                        .checked_sub(fee_shannons)
                        .expect("fee exceeds input capacity"),
                )
                .lock(fee_lock)
                .build(),
        )
        .output_data(Bytes::new().pack())
        .cell_deps(fee_deps)
        .witness(
            WitnessArgs::new_builder()
                .input_type(Some(Bytes::copy_from_slice(frame)).pack())
                .build()
                .as_bytes()
                .pack(),
        )
        .build()
}

pub fn build_reduced_release_body(
    state_point: OutPoint,
    vault_point: OutPoint,
    fee: OutPoint,
    state_capacity: u64,
    state_lock: Script,
    state_type: Script,
    after_data: Vec<u8>,
    retained_capacity: u64,
    vault_lock: Script,
    payout_capacity: u64,
    payout_lock: Script,
    fee_change: u64,
    fee_lock: Script,
    fee_deps: Vec<CellDep>,
) -> TransactionView {
    TransactionBuilder::default()
        .input(
            CellInput::new_builder()
                .previous_output(state_point)
                .build(),
        )
        .input(
            CellInput::new_builder()
                .previous_output(vault_point)
                .build(),
        )
        .input(CellInput::new_builder().previous_output(fee).build())
        .output(state_cell(state_capacity, &state_lock, &state_type))
        .output_data(Bytes::from(after_data).pack())
        .output(
            CellOutput::new_builder()
                .capacity(retained_capacity)
                .lock(vault_lock)
                .build(),
        )
        .output_data(Bytes::new().pack())
        .output(
            CellOutput::new_builder()
                .capacity(payout_capacity)
                .lock(payout_lock)
                .build(),
        )
        .output_data(Bytes::new().pack())
        .output(
            CellOutput::new_builder()
                .capacity(fee_change)
                .lock(fee_lock)
                .build(),
        )
        .output_data(Bytes::new().pack())
        .cell_deps(fee_deps)
        .witness(Bytes::new())
        .build()
}

pub fn build_reduced_child_body(
    state_point: OutPoint,
    points: &[MultiAssetOutPoint],
    fee: OutPoint,
    state_capacity: u64,
    state_lock: Script,
    state_type: Script,
    after_data: &[u8],
    retained_capacity: u64,
    vault_lock: Script,
    materialisation: &FactoryMultiAssetMaterialisation,
    vault_types: &[Option<Script>],
    fee_change: u64,
    fee_lock: Script,
    fee_deps: Vec<CellDep>,
) -> TransactionBuilder {
    let mut builder = TransactionBuilder::default().input(
        CellInput::new_builder()
            .previous_output(state_point)
            .build(),
    );
    for source_point in points {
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
        .input(CellInput::new_builder().previous_output(fee).build())
        .output(state_cell(state_capacity, &state_lock, &state_type))
        .output_data(Bytes::copy_from_slice(after_data).pack())
        .output(
            CellOutput::new_builder()
                .capacity(retained_capacity)
                .lock(vault_lock)
                .build(),
        )
        .output_data(Bytes::new().pack());
    for child in &materialisation.children {
        let package = &child.recovery;
        let state_type = Script::from_slice(&package.scripts.state_type).unwrap();
        let state_lock = Script::from_slice(&package.scripts.state_lock).unwrap();
        let vault_lock = Script::from_slice(&package.scripts.vault_lock).unwrap();
        let mut creation = package.state.clone();
        creation.header.state_number = 0;
        creation.header.phase = Phase::Active;
        creation.vault_outpoint_set_root = [0; 32];
        builder = builder
            .output(state_cell(
                child.recovery.state_carrier_capacity,
                &state_lock,
                &state_type,
            ))
            .output_data(Bytes::from(creation.encode().unwrap().to_vec()).pack());
        builder = manifest_outputs(builder, &package.manifest, &vault_lock, vault_types);
    }
    builder = builder
        .output(
            CellOutput::new_builder()
                .capacity(fee_change)
                .lock(fee_lock)
                .build(),
        )
        .output_data(Bytes::new().pack())
        .cell_deps(fee_deps)
        .witness(Bytes::new());
    builder
}

pub fn sign_fee_input(
    tx: TransactionView,
    input_index: usize,
    key: &SigningKey,
) -> TransactionView {
    sign_wallet_group(tx, &[input_index], key)
}

/// Sign all inputs sharing a standard wallet lock after the raw body and all
/// dependencies are final. Preserve type witnesses on the first group input.
pub fn sign_wallet_group(
    tx: TransactionView,
    indices: &[usize],
    key: &SigningKey,
) -> TransactionView {
    let input_count = tx.inputs().len();
    assert!(!indices.is_empty());
    assert!(indices.iter().all(|i| *i < input_count));
    assert!(indices.windows(2).all(|pair| pair[0] < pair[1]));
    let input_index = indices[0];
    let mut witnesses: Vec<_> = tx.witnesses().into_iter().collect();
    while witnesses.len() < input_count {
        witnesses.push(WitnessArgs::default().as_bytes().pack());
    }
    let original = WitnessArgs::from_slice(&witnesses[input_index].raw_data())
        .expect("wallet witness must be valid WitnessArgs");
    let blank = original
        .clone()
        .as_builder()
        .lock(Some(Bytes::from(vec![0; 65])).pack())
        .build();
    witnesses[input_index] = blank.as_bytes().pack();
    let unsigned = tx.as_advanced_builder().set_witnesses(witnesses).build();

    let first = unsigned.witnesses().get(input_index).unwrap().raw_data();
    let mut preimage = unsigned.hash().as_slice().to_vec();
    preimage.extend_from_slice(&(first.len() as u64).to_le_bytes());
    preimage.extend_from_slice(&first);
    for index in indices.iter().skip(1) {
        let bytes = unsigned.witnesses().get(*index).unwrap().raw_data();
        preimage.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        preimage.extend_from_slice(&bytes);
    }
    for witness in unsigned.witnesses().into_iter().skip(input_count) {
        let bytes = witness.raw_data();
        preimage.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        preimage.extend_from_slice(&bytes);
    }
    let digest = morph_core::hash::blake2b256(&preimage);
    let (signature, recovery_id) = key.sign_prehash_recoverable(&digest);
    let recovered =
        k256::ecdsa::VerifyingKey::recover_from_prehash(&digest, &signature, recovery_id)
            .expect("fee-wallet signature recovers locally");
    assert_eq!(
        recovered.to_sec1_point(true),
        key.verifying_key().to_sec1_point(true),
        "fee-wallet recoverable signature matches the committed wallet key",
    );
    let mut signature_bytes = [0; 65];
    signature_bytes[..64].copy_from_slice(signature.to_bytes().as_ref());
    signature_bytes[64] = recovery_id.to_byte();
    let witness = original
        .as_builder()
        .lock(Some(Bytes::copy_from_slice(&signature_bytes)).pack())
        .build();
    let mut witnesses: Vec<_> = unsigned.witnesses().into_iter().collect();
    witnesses[input_index] = witness.as_bytes().pack();
    unsigned
        .as_advanced_builder()
        .set_witnesses(witnesses)
        .build()
}
