#![no_std]
#![no_main]
#![forbid(unsafe_code)]
use ckb_std::{default_alloc, entry};
entry!(entrypoint);
default_alloc!();
use ckb_std::{
    ckb_constants::Source,
    ckb_types::{core::ScriptHashType, packed::Script, prelude::*},
    high_level::{
        load_cell_capacity, load_cell_data, load_cell_lock, load_cell_lock_hash,
        load_cell_type_hash, load_input, load_input_out_point, load_script, load_script_hash,
        load_transaction, load_witness_args,
    },
};
use morph_script_common::{
    Result, ScriptError,
    atomic_factory::{AtomicFactoryState, PHASE_INITIAL_RECOVERY, PHASE_PUBLISHED},
    blake2b256,
    multi_asset::multi_asset_occupied_capacity,
    validate_relative_block_since,
};

// These are CKB data hashes of the isolated, separately compiled authority scripts.
const VAULT_CODE_HASH: [u8; 32] = [
    0x03, 0xdf, 0xa7, 0xf1, 0x8e, 0x66, 0xb3, 0x86, 0xd5, 0xa7, 0x93, 0x94, 0xe6, 0xbf, 0xaa, 0xde,
    0x5f, 0x03, 0x18, 0x5c, 0xaa, 0x75, 0xc3, 0x10, 0x35, 0x37, 0x18, 0x86, 0xa2, 0xc7, 0x1f, 0xf9,
];
const ALWAYS_SUCCESS_CODE_HASH: [u8; 32] = [
    0xe6, 0x83, 0xb0, 0x41, 0x39, 0x34, 0x47, 0x68, 0x34, 0x84, 0x99, 0xc2, 0x3e, 0xb1, 0x32, 0x6d,
    0x5a, 0x52, 0xd6, 0xdb, 0x00, 0x6c, 0x0d, 0x2f, 0xec, 0xe0, 0x0a, 0x83, 0x1f, 0x36, 0x60, 0xd7,
];
const FEE_LOCK_CODE_HASH: [u8; 32] = [
    0x88, 0xd9, 0x21, 0x61, 0xc1, 0xaa, 0xf5, 0xca, 0x79, 0x2b, 0x09, 0x39, 0x91, 0x4a, 0xca, 0xf5,
    0xe9, 0x6f, 0x9e, 0xb1, 0x35, 0x56, 0x56, 0x5b, 0x3e, 0xde, 0xf5, 0xd0, 0x94, 0xc6, 0xa8, 0xf5,
];
const VAULT_OUTPUT_INDEX: u32 = 1;

fn entrypoint() -> i8 {
    match run() {
        Ok(()) => 0,
        Err(error) => error as i8,
    }
}

fn run() -> Result<()> {
    let script = load_script().map_err(|_| ScriptError::Encoding)?;
    if script.hash_type().as_slice() != [ScriptHashType::Data1 as u8] {
        return Err(ScriptError::UnsupportedProtocolProfile);
    }
    let type_hash = load_script_hash().map_err(|_| ScriptError::Encoding)?;
    if load_cell_data(1, Source::GroupInput).is_ok()
        || load_cell_data(1, Source::GroupOutput).is_ok()
    {
        return Err(ScriptError::WrongGroupShape);
    }
    let before = load_cell_data(0, Source::GroupInput).ok();
    let after = load_cell_data(0, Source::GroupOutput).ok();
    match (before, after) {
        (None, Some(data)) => root_funding(&data, &script, &type_hash),
        (Some(old), Some(new)) => state_transition(&old, &new, &script, &type_hash),
        (Some(old), None) => terminal_settlement(&old, &script, &type_hash),
        _ => Err(ScriptError::WrongGroupShape),
    }
}

fn root_funding(raw: &[u8], script: &Script, type_hash: &[u8; 32]) -> Result<()> {
    let state = AtomicFactoryState::parse(raw)?;
    let args = script.args().raw_data();
    if args.len() != 32
        || state.phase() != PHASE_INITIAL_RECOVERY
        || state.vault_outpoint() != [0u8; 36]
        || state.state_number() != 0
    {
        return Err(ScriptError::FundingAnchorMismatch);
    }
    verify_state_certificate(&state, &script, type_hash)?;
    validate_context(&state, type_hash)?;
    if input_count() != 1
        || output_count() != 3
        || load_input_out_point(0, Source::GroupInput).is_ok()
        || load_cell_type_hash(0, Source::Output)
            .map_err(|_| ScriptError::Encoding)?
            .as_ref()
            .map(|h| h.as_slice())
            != Some(type_hash.as_slice())
    {
        return Err(ScriptError::WrongGroupShape);
    }
    let input = load_input(0, Source::Input).map_err(|_| ScriptError::Encoding)?;
    let output_index = 0u64.to_le_bytes();
    let expected_anchor = blake2b256(&[input.as_slice(), &output_index]);
    if args.as_ref() != expected_anchor.as_slice() {
        return Err(ScriptError::FundingAnchorMismatch);
    }
    validate_state_lock(0, Source::Output, type_hash)?;
    let state_capacity =
        load_cell_capacity(0, Source::Output).map_err(|_| ScriptError::Encoding)?;
    if state_capacity != state.carrier_capacity()
        || state_capacity
            < multi_asset_occupied_capacity(
                load_cell_lock(0, Source::Output)
                    .map_err(|_| ScriptError::Encoding)?
                    .as_slice(),
                Some(script.as_slice()),
                raw.len() as u64,
            )?
    {
        return Err(ScriptError::OutputBelowOccupiedCapacity);
    }
    let vault_amount = state
        .allocation_sum()
        .ok_or(ScriptError::CapacityUnderflow)?;
    validate_vault_cell(1, Source::Output, &state, type_hash, vault_amount)?;
    let fee_lock = validate_fee_input(0)?;
    validate_change_output(
        2,
        &fee_lock,
        load_cell_capacity(0, Source::Input).map_err(|_| ScriptError::Encoding)?,
    )?;
    Ok(())
}

fn state_transition(
    old_raw: &[u8],
    new_raw: &[u8],
    script: &Script,
    type_hash: &[u8; 32],
) -> Result<()> {
    let old = AtomicFactoryState::parse(old_raw)?;
    let new = AtomicFactoryState::parse(new_raw)?;
    validate_state_input(&old, type_hash)?;
    validate_context(&old, type_hash)?;
    validate_context(&new, type_hash)?;
    reject_legacy_witness()?;
    verify_state_certificate(&old, script, type_hash)?;
    if !old.immutable_context_matches(&new) || old.carrier_capacity() != new.carrier_capacity() {
        return Err(ScriptError::HeaderContextChanged);
    }
    if ![PHASE_INITIAL_RECOVERY, PHASE_PUBLISHED].contains(&old.phase())
        || ![PHASE_INITIAL_RECOVERY, PHASE_PUBLISHED].contains(&new.phase())
    {
        return Err(ScriptError::NewStateNotSettling);
    }
    if input_count() < 1
        || output_count() < 1
        || load_input_out_point(0, Source::GroupInput).map_err(|_| ScriptError::Encoding)?
            != load_input_out_point(0, Source::Input).map_err(|_| ScriptError::Encoding)?
        || load_input(0, Source::Input)
            .map_err(|_| ScriptError::Encoding)?
            .since()
            .unpack()
            != 0u64
        || load_cell_capacity(0, Source::Input).map_err(|_| ScriptError::Encoding)?
            != load_cell_capacity(0, Source::Output).map_err(|_| ScriptError::Encoding)?
        || load_cell_lock(0, Source::Input).map_err(|_| ScriptError::Encoding)?
            != load_cell_lock(0, Source::Output).map_err(|_| ScriptError::Encoding)?
    {
        return Err(ScriptError::StateCarrierMismatch);
    }
    validate_state_lock(0, Source::Input, type_hash)?;
    validate_state_lock(0, Source::Output, type_hash)?;
    if load_cell_type_hash(0, Source::Output)
        .map_err(|_| ScriptError::Encoding)?
        .as_ref()
        .map(|h| h.as_slice())
        != Some(type_hash.as_slice())
    {
        return Err(ScriptError::StateTypeMismatch);
    }
    if old.vault_outpoint() != new.vault_outpoint() {
        return activation_or_reject(&old, &new, script, type_hash);
    }
    if old.vault_outpoint() == [0u8; 36] {
        return Err(ScriptError::VaultActivationInvalid);
    }
    if old.phase() != PHASE_INITIAL_RECOVERY && old.phase() != PHASE_PUBLISHED
        || new.phase() != PHASE_PUBLISHED
        || new.state_number() <= old.state_number()
    {
        return Err(ScriptError::NonMonotonicStateNumber);
    }
    verify_state_certificate(&new, script, type_hash)?;
    if new.allocation_sum() != old.allocation_sum() {
        return Err(ScriptError::CapacityUnderflow);
    }
    reject_vault_inputs(&old)?;
    if input_count() != 2 || output_count() != 2 {
        return Err(ScriptError::WrongGroupShape);
    }
    let fee_lock = validate_fee_input(1)?;
    validate_change_output(
        1,
        &fee_lock,
        load_cell_capacity(1, Source::Input).map_err(|_| ScriptError::Encoding)?,
    )?;
    Ok(())
}

fn activation_or_reject(
    old: &AtomicFactoryState,
    new: &AtomicFactoryState,
    script: &Script,
    type_hash: &[u8; 32],
) -> Result<()> {
    if old.phase() != PHASE_INITIAL_RECOVERY
        || new.phase() != PHASE_INITIAL_RECOVERY
        || old.vault_outpoint() != [0u8; 36]
        || new.vault_outpoint() == [0u8; 36]
        || old.state_number() != 0
        || new.state_number() != 0
        || old.allocation(0) != new.allocation(0)
        || old.allocation(1) != new.allocation(1)
        || old.certificate() != new.certificate()
        || input_count() != 2
        || output_count() != 2
    {
        return Err(ScriptError::VaultActivationInvalid);
    }
    verify_state_certificate(old, script, type_hash)?;
    verify_state_certificate(new, script, type_hash)?;
    let state_point =
        load_input_out_point(0, Source::GroupInput).map_err(|_| ScriptError::Encoding)?;
    let mut expected = state_point.tx_hash().as_slice().to_vec();
    expected.extend_from_slice(&VAULT_OUTPUT_INDEX.to_le_bytes());
    if new.vault_outpoint() != expected.as_slice() {
        return Err(ScriptError::VaultOutPointMismatch);
    }
    let tx = load_transaction().map_err(|_| ScriptError::Encoding)?;
    let deps = tx.raw().cell_deps();
    let mut found = None;
    for (i, dep) in deps.into_iter().enumerate() {
        if dep.out_point().as_slice() == expected.as_slice() {
            if dep.dep_type().as_slice() != [0] {
                return Err(ScriptError::VaultOutPointMismatch);
            }
            found = Some(i);
            break;
        }
    }
    let dep_index = found.ok_or(ScriptError::VaultOutPointMismatch)?;
    validate_vault_cell(
        dep_index,
        Source::CellDep,
        new,
        type_hash,
        new.allocation_sum().ok_or(ScriptError::CapacityUnderflow)?,
    )?;
    validate_state_lock(0, Source::Input, type_hash)?;
    validate_state_lock(0, Source::Output, type_hash)?;
    if load_cell_capacity(0, Source::Input).map_err(|_| ScriptError::Encoding)?
        != load_cell_capacity(0, Source::Output).map_err(|_| ScriptError::Encoding)?
        || load_cell_lock(0, Source::Input).map_err(|_| ScriptError::Encoding)?
            != load_cell_lock(0, Source::Output).map_err(|_| ScriptError::Encoding)?
        || load_cell_type_hash(0, Source::Output)
            .map_err(|_| ScriptError::Encoding)?
            .as_ref()
            .map(|h| h.as_slice())
            != Some(type_hash.as_slice())
    {
        return Err(ScriptError::StateCarrierMismatch);
    }
    let fee_lock = validate_fee_input(1)?;
    validate_change_output(
        1,
        &fee_lock,
        load_cell_capacity(1, Source::Input).map_err(|_| ScriptError::Encoding)?,
    )?;
    let _ = script;
    Ok(())
}

fn terminal_settlement(raw: &[u8], script: &Script, type_hash: &[u8; 32]) -> Result<()> {
    let state = AtomicFactoryState::parse(raw)?;
    validate_context(&state, type_hash)?;
    validate_state_input(&state, type_hash)?;
    reject_legacy_witness()?;
    let executing_script = load_script().map_err(|_| ScriptError::Encoding)?;
    verify_state_certificate(&state, &executing_script, type_hash)?;
    if ![PHASE_INITIAL_RECOVERY, PHASE_PUBLISHED].contains(&state.phase()) {
        return Err(ScriptError::NewStateNotSettling);
    }
    let since = load_input(0, Source::Input)
        .map_err(|_| ScriptError::Encoding)?
        .since()
        .unpack();
    let required =
        relative_block_since(state.challenge_blocks()).map_err(|_| ScriptError::Encoding)?;
    validate_relative_block_since(since, required)?;
    let state_point =
        load_input_out_point(0, Source::GroupInput).map_err(|_| ScriptError::Encoding)?;
    if state_point != load_input_out_point(0, Source::Input).map_err(|_| ScriptError::Encoding)? {
        return Err(ScriptError::WrongGroupShape);
    }
    let expected_vault = if state.vault_outpoint() == [0u8; 36] {
        let state_index: u32 = state_point.index().unpack();
        if state.phase() != PHASE_INITIAL_RECOVERY || state_index != 0 {
            return Err(ScriptError::VaultOutPointMismatch);
        }
        let mut point = state_point.tx_hash().as_slice().to_vec();
        point.extend_from_slice(&VAULT_OUTPUT_INDEX.to_le_bytes());
        point
    } else {
        state.vault_outpoint().to_vec()
    };
    if input_count() != 3
        || load_input_out_point(1, Source::Input)
            .map_err(|_| ScriptError::Encoding)?
            .as_slice()
            != expected_vault.as_slice()
    {
        return Err(ScriptError::VaultOutPointMismatch);
    }
    let vault_capacity = state
        .allocation_sum()
        .ok_or(ScriptError::CapacityUnderflow)?;
    validate_vault_cell(1, Source::Input, &state, type_hash, vault_capacity)?;
    let fee_lock = validate_fee_input(2)?;
    let state_capacity = load_cell_capacity(0, Source::Input).map_err(|_| ScriptError::Encoding)?;
    if state_capacity != state.carrier_capacity() {
        return Err(ScriptError::StateCarrierMismatch);
    }
    let mut output = 0usize;
    for i in 0..2 {
        let amount = state.allocation(i);
        if amount == 0 {
            continue;
        }
        let lock = Script::from_slice(state.member_script(i))
            .map_err(|_| ScriptError::MultiAssetEncoding)?;
        check_plain_output(output, &lock, amount)?;
        output += 1;
    }
    let carrier = carrier_lock_script(type_hash);
    check_plain_output(output, &carrier, state_capacity)?;
    output += 1;
    let fee_input_capacity =
        load_cell_capacity(2, Source::Input).map_err(|_| ScriptError::Encoding)?;
    validate_change_output(output, &fee_lock, fee_input_capacity)?;
    output += 1;
    if output_count() != output {
        return Err(ScriptError::WrongGroupShape);
    }
    let _ = script;
    Ok(())
}

fn validate_context(state: &AtomicFactoryState, type_hash: &[u8; 32]) -> Result<()> {
    let script = load_script().map_err(|_| ScriptError::Encoding)?;
    if script.args().raw_data().len() != 32 || state.allocation_sum().is_none() {
        return Err(ScriptError::HeaderContextChanged);
    }
    let carrier = carrier_lock_script(type_hash);
    let vault_lock_hash = vault_lock_script(type_hash).calc_script_hash();
    if carrier.calc_script_hash() == vault_lock_hash {
        return Err(ScriptError::MultiAssetCommitmentMismatch);
    }
    for i in 0..2 {
        let payout = Script::from_slice(state.member_script(i))
            .map_err(|_| ScriptError::MultiAssetEncoding)?;
        if payout.calc_script_hash().as_slice() != state.member_id(i) {
            return Err(ScriptError::ParticipantCommitmentMismatch);
        }
        let amount = state.allocation(i);
        if amount > 0 && amount < multi_asset_occupied_capacity(payout.as_slice(), None, 0)? {
            return Err(ScriptError::MultiAssetCapacityMismatch);
        }
    }
    let min_carrier = multi_asset_occupied_capacity(
        carrier.as_slice(),
        Some(script.as_slice()),
        state.raw().len() as u64,
    )?;
    if state.carrier_capacity() < min_carrier {
        return Err(ScriptError::OutputBelowOccupiedCapacity);
    }
    Ok(())
}

fn validate_state_input(state: &AtomicFactoryState, type_hash: &[u8; 32]) -> Result<()> {
    if load_cell_type_hash(0, Source::GroupInput)
        .map_err(|_| ScriptError::Encoding)?
        .as_ref()
        .map(|h| h.as_slice())
        != Some(type_hash.as_slice())
        || load_cell_capacity(0, Source::GroupInput).map_err(|_| ScriptError::Encoding)?
            != state.carrier_capacity()
    {
        return Err(ScriptError::StateTypeMismatch);
    }
    validate_state_lock(0, Source::GroupInput, type_hash)
}

fn validate_state_lock(index: usize, source: Source, type_hash: &[u8; 32]) -> Result<()> {
    let lock = load_cell_lock(index, source).map_err(|_| ScriptError::Encoding)?;
    if lock.args().raw_data().as_ref() != type_hash.as_slice() {
        return Err(ScriptError::StateTypeMismatch);
    }
    Ok(())
}

fn validate_vault_cell(
    index: usize,
    source: Source,
    _state: &AtomicFactoryState,
    type_hash: &[u8; 32],
    capacity: u64,
) -> Result<()> {
    let lock = load_cell_lock(index, source).map_err(|_| ScriptError::Encoding)?;
    let expected_vault_lock_hash = vault_lock_script(type_hash).calc_script_hash();
    if lock.code_hash().as_slice() != VAULT_CODE_HASH
        || lock.hash_type().as_slice() != [ScriptHashType::Data1 as u8]
        || lock.args().raw_data().as_ref() != type_hash.as_slice()
        || load_cell_type_hash(index, source)
            .map_err(|_| ScriptError::Encoding)?
            .is_some()
        || !load_cell_data(index, source)
            .map_err(|_| ScriptError::Encoding)?
            .is_empty()
        || load_cell_lock_hash(index, source)
            .map_err(|_| ScriptError::Encoding)?
            .as_slice()
            != expected_vault_lock_hash.as_slice()
        || load_cell_capacity(index, source).map_err(|_| ScriptError::Encoding)? != capacity
        || capacity < multi_asset_occupied_capacity(lock.as_slice(), None, 0)?
    {
        return Err(ScriptError::VaultOutPointMismatch);
    }
    Ok(())
}

fn validate_fee_input(index: usize) -> Result<Script> {
    let lock = load_cell_lock(index, Source::Input).map_err(|_| ScriptError::Encoding)?;
    if lock.code_hash().as_slice() != FEE_LOCK_CODE_HASH
        || lock.hash_type().as_slice() != [ScriptHashType::Data1 as u8]
        || load_cell_type_hash(index, Source::Input)
            .map_err(|_| ScriptError::Encoding)?
            .is_some()
        || !load_cell_data(index, Source::Input)
            .map_err(|_| ScriptError::Encoding)?
            .is_empty()
    {
        return Err(ScriptError::SponsorFeeMismatch);
    }
    Ok(lock)
}

fn validate_change_output(index: usize, fee_lock: &Script, fee_input_capacity: u64) -> Result<()> {
    let cap = load_cell_capacity(index, Source::Output).map_err(|_| ScriptError::Encoding)?;
    let lock = load_cell_lock(index, Source::Output).map_err(|_| ScriptError::Encoding)?;
    if lock != *fee_lock
        || cap > fee_input_capacity
        || load_cell_type_hash(index, Source::Output)
            .map_err(|_| ScriptError::Encoding)?
            .is_some()
        || !load_cell_data(index, Source::Output)
            .map_err(|_| ScriptError::Encoding)?
            .is_empty()
    {
        return Err(ScriptError::SponsorFeeMismatch);
    }
    Ok(())
}

fn check_plain_output(index: usize, expected_lock: &Script, capacity: u64) -> Result<()> {
    let lock = load_cell_lock(index, Source::Output).map_err(|_| ScriptError::Encoding)?;
    if lock != *expected_lock
        || load_cell_capacity(index, Source::Output).map_err(|_| ScriptError::Encoding)? != capacity
        || load_cell_type_hash(index, Source::Output)
            .map_err(|_| ScriptError::Encoding)?
            .is_some()
        || !load_cell_data(index, Source::Output)
            .map_err(|_| ScriptError::Encoding)?
            .is_empty()
        || capacity < multi_asset_occupied_capacity(lock.as_slice(), None, 0)?
    {
        return Err(ScriptError::MultiAssetConservationMismatch);
    }
    Ok(())
}

fn reject_legacy_witness() -> Result<()> {
    let witness = load_witness_args(0, Source::GroupInput).map_err(|_| ScriptError::Encoding)?;
    if witness.input_type().to_opt().is_some() || witness.output_type().to_opt().is_some() {
        return Err(ScriptError::UnsupportedProtocolProfile);
    }
    Ok(())
}

fn reject_vault_inputs(_state: &AtomicFactoryState) -> Result<()> {
    let type_hash = load_script_hash().map_err(|_| ScriptError::Encoding)?;
    let expected_vault_lock_hash = vault_lock_script(&type_hash).calc_script_hash();
    for i in 0..input_count() {
        if load_cell_lock_hash(i, Source::Input)
            .map_err(|_| ScriptError::Encoding)?
            .as_slice()
            == expected_vault_lock_hash.as_slice()
        {
            return Err(ScriptError::VaultOutPointMismatch);
        }
    }
    Ok(())
}

fn verify_state_certificate(
    state: &AtomicFactoryState,
    executing_script: &Script,
    type_hash: &[u8; 32],
) -> Result<()> {
    let args = executing_script.args().raw_data();
    let anchor: [u8; 32] = args
        .as_ref()
        .try_into()
        .map_err(|_| ScriptError::Encoding)?;
    let deployment_hash: [u8; 32] = executing_script
        .code_hash()
        .as_slice()
        .try_into()
        .map_err(|_| ScriptError::Encoding)?;
    let vault_lock_hash: [u8; 32] = vault_lock_script(type_hash)
        .calc_script_hash()
        .as_slice()
        .try_into()
        .map_err(|_| ScriptError::Encoding)?;
    state.verify_certificate(
        &anchor,
        &deployment_hash,
        type_hash,
        &VAULT_CODE_HASH,
        &vault_lock_hash,
    )
}

fn vault_lock_script(type_hash: &[u8; 32]) -> Script {
    Script::new_builder()
        .code_hash(VAULT_CODE_HASH.pack())
        .hash_type(ScriptHashType::Data1)
        .args(type_hash.as_slice().pack())
        .build()
}

fn carrier_lock_script(type_hash: &[u8; 32]) -> Script {
    Script::new_builder()
        .code_hash(ALWAYS_SUCCESS_CODE_HASH.pack())
        .hash_type(ScriptHashType::Data1)
        .args(type_hash.as_slice().pack())
        .build()
}

fn input_count() -> usize {
    let mut n = 0;
    while load_input_out_point(n, Source::Input).is_ok() {
        n += 1;
    }
    n
}
fn output_count() -> usize {
    let mut n = 0;
    while load_cell_capacity(n, Source::Output).is_ok() {
        n += 1;
    }
    n
}

fn relative_block_since(blocks: u64) -> Result<u64> {
    // Morph's public helper uses the exact CKB relative block-number encoding.
    morph_script_common::relative_block_since(blocks).map_err(|_| ScriptError::Encoding)
}
