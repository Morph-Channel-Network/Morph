//! A retirement bridge spends State0 and Vault1 atomically. The old Type
//! verifies accounting and signatures once. The new Type and old Vault
//! authenticate the old Type as the executing verifier.
use super::*;
use crate::multi_asset::multi_asset_outpoint_set_commitment;
use ckb_std::ckb_types::packed::{Script, Transaction};

fn type_at(source: Source) -> Result<Script> {
    load_cell_type(0, source)
        .map_err(encoding)?
        .ok_or(ScriptError::StateCellMissing)
}

fn same_program(a: &Script, b: &Script) -> bool {
    a.code_hash() == b.code_hash() && a.hash_type() == b.hash_type()
}

pub(super) fn verify_vault(raw: &[u8], factory: &[u8], type_hash: &[u8]) -> Result<()> {
    let proof = FactorySuccessionWitness::parse(raw)?;
    let old_type = type_at(Source::Input)?;
    let args = old_type.args().raw_data();
    let profile = FactoryTypeProfile::parse(&args)?;
    crate::multi_asset::require_immutable_authority_script(old_type.as_slice())?;
    if profile.factory_id != factory
        || blake2b256(&[old_type.as_slice()]) != type_hash
        || load_script_hash().map_err(encoding)? != proof.source.entry(0)?.lock_hash
        || load_cell_lock_hash(1, Source::Input).map_err(encoding)?
            != proof.source.entry(0)?.lock_hash
    {
        return bad();
    }
    Ok(())
}

pub(super) fn verify_type(raw: &[u8], script: &Script, tx: &Transaction) -> Result<()> {
    let old_type = type_at(Source::Input)?;
    let new_type = type_at(Source::Output)?;
    if old_type == new_type || !same_program(&old_type, &new_type) {
        return bad();
    }
    if *script == new_type {
        return Ok(());
    }
    if *script != old_type {
        return bad();
    }
    let body = tx.raw();
    let inputs = body.inputs();
    let outputs = body.outputs();
    if inputs.len() != 3
        || !(3..=4).contains(&outputs.len())
        || inputs
            .into_iter()
            .any(|input| u64::from(input.since()) != 0)
        || !body.header_deps().is_empty()
    {
        return bad();
    }

    let old_bytes = load_cell_data(0, Source::Input).map_err(encoding)?;
    let new_bytes = load_cell_data(0, Source::Output).map_err(encoding)?;
    let old = FactoryMultiAssetStateHeader::parse(&old_bytes)?;
    let new = FactoryMultiAssetStateHeader::parse(&new_bytes)?;
    let old_args = old_type.args().raw_data();
    let new_args = new_type.args().raw_data();
    let old_profile = FactoryTypeProfile::parse(&old_args)?;
    let new_profile = FactoryTypeProfile::parse(&new_args)?;
    old_profile.validate_header(&old)?;
    new_profile.validate_header(&new)?;
    if old_profile.challenge_since.is_none()
        || old_profile.challenge_since != new_profile.challenge_since
        || blake2b256(&[
            load_input(0, Source::Input).map_err(encoding)?.as_slice(),
            &0u64.to_le_bytes(),
        ]) != new.factory_id()
    {
        return bad();
    }

    let old_hash = blake2b256(&[old_type.as_slice()]);
    let new_hash = blake2b256(&[new_type.as_slice()]);
    let old_lock = load_cell_lock(0, Source::Input).map_err(encoding)?;
    let new_lock = load_cell_lock(0, Source::Output).map_err(encoding)?;
    if !same_program(&old_lock, &new_lock)
        || load_cell_capacity(0, Source::Input).map_err(encoding)?
            != load_cell_capacity(0, Source::Output).map_err(encoding)?
    {
        return bad();
    }
    check_state_lock(0, Source::Input, &old_hash)?;
    check_state_lock(0, Source::Output, &new_hash)?;

    let proof = FactorySuccessionWitness::parse(raw)?;
    let leaving = proof.validate_allocations(&old, &new)?;
    let point = load_input_out_point(1, Source::Input).map_err(encoding)?;
    if multi_asset_outpoint_set_commitment(&proof.source.commitment(), 1, point.as_slice())?
        != old.outpoint_root()
        || !same_program(
            &load_cell_lock(1, Source::Input).map_err(encoding)?,
            &load_cell_lock(1, Source::Output).map_err(encoding)?,
        )
    {
        return bad();
    }
    for (source, manifest, id, ty, points) in [
        (
            Source::Input,
            &proof.source,
            old.factory_id(),
            &old_hash,
            Some(point.as_slice()),
        ),
        (
            Source::Output,
            &proof.successor,
            new.factory_id(),
            &new_hash,
            None,
        ),
    ] {
        let positions = verify_vault_manifest_set(manifest, points, source)?;
        if positions[0] != 1
            || manifest.entry(0)?.allocation.reserve
                < load_cell_occupied_capacity(1, source).map_err(encoding)?
        {
            return bad();
        }
        check_vault_args(manifest, &positions, source, id, ty)?;
    }
    verify_payment(outputs.len(), leaving)?;
    proof.verify_signatures(&load_tx_hash().map_err(encoding)?)
}

fn plain_capacity(index: usize, source: Source) -> Result<(u64, u64, Script)> {
    let lock = load_cell_lock(index, source).map_err(encoding)?;
    let capacity = load_cell_capacity(index, source).map_err(encoding)?;
    let occupied = load_cell_occupied_capacity(index, source).map_err(encoding)?;
    if load_cell_type_hash(index, source)
        .map_err(encoding)?
        .is_some()
        || !load_cell_data(index, source).map_err(encoding)?.is_empty()
        || capacity < occupied
    {
        return bad();
    }
    for i in 0..2 {
        if same_program(&lock, &load_cell_lock(i, Source::Input).map_err(encoding)?) {
            return bad();
        }
    }
    Ok((capacity, occupied, lock))
}

fn verify_payment(outputs: usize, leaving: u64) -> Result<()> {
    if outputs != 3 + usize::from(leaving != 0) {
        return bad();
    }
    let topup = if leaving != 0 {
        let (capacity, occupied, _) = plain_capacity(2, Source::Output)?;
        if leaving.checked_add(occupied) != Some(capacity) {
            return bad();
        }
        occupied
    } else {
        0
    };
    let (funding, _, fee_lock) = plain_capacity(2, Source::Input)?;
    let (change, _, change_lock) = plain_capacity(outputs - 1, Source::Output)?;
    if fee_lock != change_lock || funding.checked_sub(change).is_none_or(|net| net <= topup) {
        return bad();
    }
    Ok(())
}
