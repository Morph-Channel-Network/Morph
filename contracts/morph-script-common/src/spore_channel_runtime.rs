//! CKB execution of the experimental single-pair profile. Input/output
//! positions are part of the protocol. Extra untyped cells fund miner fees.
use crate::{
    multi_asset::MultiAssetVaultArgs,
    relative_block_since,
    spore_channel::{CARRIER, CHALLENGE_BLOCKS, CONFIG, COOPERATE, Channel, FINALISE, PUBLISH},
    spore_custody::{ResolvedPairCell, SporeSettlementContext},
    spore_rna::{Result, RnaError},
    spore_rna_runtime::find_type,
    validate_relative_block_since,
};
use ckb_std::{
    ckb_constants::Source::{self, Input, Output},
    ckb_types::prelude::*,
    error::SysError,
    high_level::*,
};

fn sys(_: SysError) -> RnaError {
    RnaError::Shape
}

fn resolved<'a>(i: usize, source: Source, data: &'a [u8]) -> Result<ResolvedPairCell<'a>> {
    Ok(ResolvedPairCell {
        type_hash: load_cell_type_hash(i, source)
            .map_err(sys)?
            .ok_or(RnaError::Pair)?,
        lock_hash: load_cell_lock_hash(i, source).map_err(sys)?,
        capacity: load_cell_capacity(i, source).map_err(sys)?,
        data,
    })
}

pub fn verify_vault() -> Result<()> {
    let script = load_script().map_err(sys)?;
    let args = script.args().raw_data();
    let vault = MultiAssetVaultArgs::parse(&args).map_err(|_| RnaError::Owner)?;
    let id = load_cell_type_hash(0, Input)
        .map_err(sys)?
        .ok_or(RnaError::Owner)?;
    let lock = load_script_hash().map_err(sys)?;
    if id != vault.state_type_hash()
        || load_cell_lock_hash(0, Input).map_err(sys)? != vault.state_lock_hash()
        || find_type(Output, &id)?.is_some()
        || load_cell_lock_hash(1, Input).map_err(sys)? != lock
        || load_cell_lock_hash(2, Input).map_err(sys)? != lock
        || load_cell_capacity(2, Source::GroupInput) != Err(SysError::IndexOutOfBound)
    {
        return Err(RnaError::Owner);
    }
    Ok(())
}

pub fn verify_state() -> Result<()> {
    let state = load_cell_data(0, Input).map_err(sys)?;
    let config = state.get(..CONFIG).ok_or(RnaError::Encoding)?;
    let channel = Channel::parse(config)?;
    let previous = &state[CONFIG..];
    let lock = load_script_hash().map_err(sys)?;
    if load_cell_type_hash(0, Input).map_err(sys)? != Some(channel.state)
        || load_cell_lock_hash(0, Input).map_err(sys)? != lock
        || load_cell_capacity(0, Input).map_err(sys)? != CARRIER
        || load_cell_capacity(1, Source::GroupInput) != Err(SysError::IndexOutOfBound)
    {
        return Err(RnaError::Owner);
    }
    let witness = load_witness(0, Input).map_err(sys)?;
    let op = *witness.first().ok_or(RnaError::Shape)?;
    let outpoint = load_input_out_point(0, Input).map_err(sys)?;
    let point = outpoint
        .as_slice()
        .try_into()
        .map_err(|_| RnaError::Shape)?;
    if op == PUBLISH {
        if load_cell_type_hash(0, Output).map_err(sys)? != Some(channel.state)
            || load_cell_lock_hash(0, Output).map_err(sys)? != lock
            || load_cell_capacity(0, Output).map_err(sys)? != CARRIER
        {
            return Err(RnaError::Transition);
        }
        let next = load_cell_data(0, Output).map_err(sys)?;
        let body = next.strip_prefix(config).ok_or(RnaError::Pair)?;
        channel.candidate(body, previous)?;
        return channel.authorise(body, None, &witness[1..]);
    }
    if find_type(Output, &channel.state)?.is_some()
        || load_cell_type_hash(0, Output).map_err(sys)?.is_some()
        || load_cell_lock_hash(0, Output).map_err(sys)? != channel.owners[0]
        || load_cell_capacity(0, Output).map_err(sys)? != CARRIER
        || !load_cell_data(0, Output).map_err(sys)?.is_empty()
    {
        return Err(RnaError::Owner);
    }
    let body = match op {
        COOPERATE if witness.len() > 129 => {
            let body = &witness[129..];
            channel.authorise(body, Some(&point), &witness[1..129])?;
            if body != previous {
                channel.candidate(body, previous)?;
            }
            body
        }
        FINALISE if witness.len() == 1 && !previous.is_empty() => {
            let since = load_input_since(0, Input).map_err(sys)?;
            let required =
                relative_block_since(CHALLENGE_BLOCKS).map_err(|_| RnaError::Transition)?;
            validate_relative_block_since(since, required).map_err(|_| RnaError::Transition)?;
            previous
        }
        _ => return Err(RnaError::Transition),
    };
    let candidate = channel.candidate(body, &[])?;
    let context = SporeSettlementContext {
        funding_context: channel.funding(),
        state_type: channel.state,
        state_outpoint: point,
        descriptor_commitment: channel.digest(body, None),
    };
    let native = load_cell_data(1, Input).map_err(sys)?;
    let frozen = load_cell_data(2, Input).map_err(sys)?;
    let output = load_cell_data(1, Output).map_err(sys)?;
    let successor = load_cell_data(2, Output).map_err(sys)?;
    candidate.verify_exit(
        &channel.pair,
        &[resolved(1, Input, &native)?, resolved(2, Input, &frozen)?],
        &[
            resolved(1, Output, &output)?,
            resolved(2, Output, &successor)?,
        ],
        &channel.owners,
        &context,
    )
}
