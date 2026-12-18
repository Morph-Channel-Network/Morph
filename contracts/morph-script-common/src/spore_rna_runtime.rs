use crate::spore_custody::{CHANNEL_RNA_POLICY_LEN, IMMUTABLE_DEP_LOCK_PREIMAGE};
use crate::spore_custody::{ChannelRnaPolicy, SPORE_CHECKPOINT_LEN, SporeCheckpoint};
use crate::spore_rna::{
    PAIRED_SPORE_DATA_LEN, Result, RnaArgs, RnaError, SECP256K1_BLAKE160, SporeCall, SporePairTag,
};
use crate::{
    blake2b256,
    multi_asset::MultiAssetVaultArgs,
    relative_block_since,
    spore_channel::{CARRIER, CHALLENGE_BLOCKS, Channel, TYPE_ID},
};
use ckb_std::ckb_constants::Source;
use ckb_std::ckb_types::{packed::Script, prelude::*};
use ckb_std::error::SysError;
use ckb_std::high_level::{
    load_cell_capacity, load_cell_data, load_cell_data_hash, load_cell_lock, load_cell_lock_hash,
    load_cell_type, load_cell_type_hash, load_input, load_script, load_script_hash,
};

const MAX_CELLS: usize = 64;
const TYPE: u8 = 1;
const DATA1: u8 = 2;

fn sys(_: SysError) -> RnaError {
    RnaError::Shape
}

pub(crate) fn fixed_data<const N: usize>(index: usize, source: Source) -> Result<[u8; N]> {
    let mut data = [0; N];
    if ckb_std::syscalls::load_cell_data(&mut data, 0, index, source).map_err(sys)? != N {
        return Err(RnaError::Encoding);
    }
    Ok(data)
}

fn unique(
    source: Source,
    mut check: impl FnMut(usize, Source) -> core::result::Result<bool, SysError>,
) -> Result<Option<usize>> {
    let mut found = None;
    for index in 0..=MAX_CELLS {
        match check(index, source) {
            Err(SysError::IndexOutOfBound) => return Ok(found),
            Ok(matched) if index < MAX_CELLS => {
                if matched && found.replace(index).is_some() {
                    return Err(RnaError::Shape);
                }
            }
            _ => return Err(RnaError::Shape),
        }
    }
    Err(RnaError::Shape)
}

pub(crate) fn find_type(source: Source, hash: &[u8; 32]) -> Result<Option<usize>> {
    unique(source, |index, source| {
        Ok(load_cell_type_hash(index, source)?.as_ref() == Some(hash))
    })
}

pub(crate) fn required_type(source: Source, hash: &[u8; 32]) -> Result<usize> {
    find_type(source, hash)?.ok_or(RnaError::Pair)
}

pub(crate) fn script_for(code: &[u8; 32], mode: u8, args: &[u8]) -> Script {
    Script::new_builder()
        .code_hash(code.pack())
        .hash_type(mode)
        .args(args.pack())
        .build()
}

pub(crate) fn script_matches(script: &Script, code: &[u8; 32], mode: u8) -> bool {
    script.code_hash().as_slice() == code && script.hash_type().as_slice() == [mode]
}

fn immutable_dep(index: usize) -> Result<()> {
    let lock = load_cell_lock(index, Source::CellDep).map_err(sys)?;
    if lock.code_hash().as_slice() != blake2b256(&[IMMUTABLE_DEP_LOCK_PREIMAGE])
        || lock.hash_type().as_slice() != [2]
        || !lock.args().raw_data().is_empty()
    {
        return Err(RnaError::Deployment);
    }
    Ok(())
}

pub(crate) fn immutable_elf_dependency(elf: &[u8; 32]) -> Result<usize> {
    let index = unique(Source::CellDep, |i, _| {
        Ok(load_cell_data_hash(i, Source::CellDep)? == *elf)
    })?
    .ok_or(RnaError::Deployment)?;
    immutable_dep(index)?;
    Ok(index)
}

pub(crate) fn typed_deployment(ty: &[u8; 32], elf: &[u8; 32]) -> Result<usize> {
    let index = unique(Source::CellDep, |i, _| {
        Ok(load_cell_type_hash(i, Source::CellDep)? == Some(*ty))
    })?
    .ok_or(RnaError::Deployment)?;
    immutable_dep(index)?;
    if load_cell_data_hash(index, Source::CellDep).map_err(sys)? != *elf {
        return Err(RnaError::Deployment);
    }
    Ok(index)
}

fn verified_policy(hash: &[u8; 32]) -> Result<(ChannelRnaPolicy, usize)> {
    let policy_dep = immutable_elf_dependency(hash)?;
    let policy = ChannelRnaPolicy::parse(&fixed_data::<CHANNEL_RNA_POLICY_LEN>(
        policy_dep,
        Source::CellDep,
    )?)?;
    let native = &policy.native;
    typed_deployment(&native.spore_type, &native.spore_elf)?;
    typed_deployment(&native.mutant_type, &native.mutant_elf)?;
    let rule_type = Script::new_builder()
        .code_hash(native.mutant_type.pack())
        .hash_type(1u8)
        .args(native.rule_id.as_slice().pack())
        .build();
    let rule = typed_deployment(&rule_type.calc_script_hash().unpack(), &native.rule_elf)?;
    if policy.state_type_elf != TYPE_ID {
        return Err(RnaError::Deployment);
    }
    Ok((policy, rule))
}

fn wallet(lock: &Script) -> bool {
    script_matches(lock, &SECP256K1_BLAKE160, TYPE) && lock.args().raw_data().len() == 20
}

struct RnaCell {
    owner: Script,
    capacity: u64,
    checkpoint: SporeCheckpoint,
}

fn rna_side(source: Source) -> Result<Option<RnaCell>> {
    let capacity = match load_cell_capacity(0, source) {
        Err(SysError::IndexOutOfBound) => return Ok(None),
        Ok(capacity) => capacity,
        Err(_) => return Err(RnaError::Shape),
    };
    if load_cell_capacity(1, source) != Err(SysError::IndexOutOfBound) {
        return Err(RnaError::Shape);
    }
    let owner = load_cell_lock(0, source).map_err(sys)?;
    let checkpoint = SporeCheckpoint::parse(&fixed_data::<SPORE_CHECKPOINT_LEN>(0, source)?)?;
    Ok(Some(RnaCell {
        owner,
        capacity,
        checkpoint,
    }))
}

fn spore_data(
    index: usize,
    source: Source,
    policy: &ChannelRnaPolicy,
    policy_hash: &[u8; 32],
) -> Result<SporePairTag> {
    let script = load_cell_type(index, source)
        .map_err(sys)?
        .ok_or(RnaError::Pair)?;
    if !script_matches(&script, &policy.native.spore_type, TYPE)
        || script.args().raw_data().len() != 32
    {
        return Err(RnaError::Pair);
    }
    let tag = SporePairTag::parse(&fixed_data::<{ PAIRED_SPORE_DATA_LEN + 32 }>(
        index, source,
    )?)?;
    if tag.rule_id != policy.native.rule_id || tag.policy != *policy_hash {
        return Err(RnaError::Pair);
    }
    Ok(tag)
}

fn check_pair(
    index: usize,
    source: Source,
    rna: &RnaCell,
    policy: &ChannelRnaPolicy,
    args: &RnaArgs,
) -> Result<u64> {
    spore_data(index, source, policy, &args.policy)?;
    if load_cell_lock(index, source).map_err(sys)? != rna.owner {
        return Err(RnaError::Owner);
    }
    load_cell_capacity(index, source).map_err(sys)
}

fn same_sequence_successor(old: &RnaCell, new: &RnaCell, wear: bool) -> Result<()> {
    let from = old.checkpoint;
    let to = new.checkpoint;
    if !wallet(&old.owner)
        || !wallet(&new.owner)
        || from.channel_state_type.is_some()
        || to.channel_state_type.is_some()
        || from.sequence.checked_add(1) != Some(to.sequence)
        || from.custody_epoch != to.custody_epoch
        || from.last_settlement != to.last_settlement
    {
        return Err(RnaError::Transition);
    }
    let valid = if wear {
        old.owner == new.owner
            && from.game.revision.checked_add(1) == Some(to.game.revision)
            && from.game.durability > to.game.durability
    } else {
        from.game == to.game
    };
    if !valid {
        return Err(RnaError::Transition);
    }
    Ok(())
}

/// The State Type ID is unique and must be born in the same transaction
/// as the frozen pair. Both immutable lock binaries are fixed by policy.
fn bind_channel(
    cell: &RnaCell,
    source: Source,
    policy: &ChannelRnaPolicy,
    args: &RnaArgs,
) -> Result<()> {
    let state = load_cell_type(0, source)
        .map_err(sys)?
        .ok_or(RnaError::Owner)?;
    let lock = load_cell_lock(0, source).map_err(sys)?;
    let state_hash: [u8; 32] = state.calc_script_hash().unpack();
    let lock_hash: [u8; 32] = lock.calc_script_hash().unpack();
    let vault_hash: [u8; 32] = cell.owner.calc_script_hash().unpack();
    let raw = cell.owner.args().raw_data();
    let vault = MultiAssetVaultArgs::parse(&raw).map_err(|_| RnaError::Owner)?;
    if !script_matches(&state, &TYPE_ID, TYPE)
        || !script_matches(&lock, &policy.state_lock_elf, DATA1)
        || !script_matches(&cell.owner, &policy.vault_lock_elf, DATA1)
        || lock.args().raw_data().as_ref() != state_hash
        || vault.state_type_hash() != state_hash
        || vault.state_lock_hash() != lock_hash
        || vault.finalise_since()
            != relative_block_since(CHALLENGE_BLOCKS).map_err(|_| RnaError::Owner)?
        || cell.checkpoint.channel_state_type != Some(state_hash)
        || load_cell_type_hash(1, source).map_err(sys)? != Some(args.spore_identity)
        || load_cell_type_hash(2, source).map_err(sys)? != Some(load_script_hash().map_err(sys)?)
    {
        return Err(RnaError::Owner);
    }
    if source == Source::Input {
        return Ok(());
    }
    immutable_elf_dependency(&policy.state_lock_elf)?;
    immutable_elf_dependency(&policy.vault_lock_elf)?;
    let first = load_input(0, Source::Input).map_err(sys)?;
    let anchor = blake2b256(&[first.as_slice(), &0u64.to_le_bytes()]);
    let encoded = load_cell_data(0, source).map_err(sys)?;
    let channel = Channel::parse(&encoded)?;
    let pair = channel.pair;
    let old = SporeCheckpoint::parse(&fixed_data::<SPORE_CHECKPOINT_LEN>(2, Source::Input)?)?;
    if state.args().raw_data().as_ref() != anchor
        || vault.funding_anchor() != anchor
        || find_type(Source::Input, &state_hash)?.is_some()
        || channel.state != state_hash
        || cell.checkpoint != channel.opening
        || old.enter_channel(state_hash)? != channel.opening
        || load_cell_capacity(0, source).map_err(sys)? != CARRIER
        || load_cell_type_hash(1, Source::Input).map_err(sys)? != Some(args.spore_identity)
        || load_cell_type_hash(2, Source::Input).map_err(sys)? != Some(pair.rna_type)
        || load_cell_lock_hash(1, Source::Input).map_err(sys)? != channel.owners[0]
        || pair.spore_type != args.spore_identity
        || pair.policy != args.policy
        || pair.rna_type != load_script_hash().map_err(sys)?
        || pair.vault_lock != vault_hash
        || pair.spore_capacity != load_cell_capacity(1, source).map_err(sys)?
        || pair.rna_capacity != cell.capacity
    {
        return Err(RnaError::Pair);
    }
    let types = [
        load_cell_type(1, source)
            .map_err(sys)?
            .ok_or(RnaError::Pair)?,
        load_cell_type(2, source)
            .map_err(sys)?
            .ok_or(RnaError::Pair)?,
    ];
    let wallets = channel
        .keys
        .map(|key| script_for(&SECP256K1_BLAKE160, TYPE, &blake2b256(&[&key])[..20]));
    pair.verify_geometry(
        cell.owner.as_slice(),
        types[0].as_slice(),
        &load_cell_data(1, source).map_err(sys)?,
        types[1].as_slice(),
        [wallets[0].as_slice(), wallets[1].as_slice()],
    )
}

pub fn verify_state() -> Result<()> {
    let script = load_script().map_err(sys)?;
    if script.hash_type().as_slice() != [DATA1] {
        return Err(RnaError::Deployment);
    }
    let args = RnaArgs::parse(script.args().raw_data().as_ref())?;
    let (policy, _) = verified_policy(&args.policy)?;
    let old = rna_side(Source::GroupInput)?;
    let new = rna_side(Source::GroupOutput)?.ok_or(RnaError::Pair)?;
    let spore_in = find_type(Source::Input, &args.spore_identity)?;
    let spore_out = find_type(Source::Output, &args.spore_identity)?;

    match (old, spore_in, spore_out) {
        (None, None, Some(index))
            if new.checkpoint == SporeCheckpoint::INITIAL && wallet(&new.owner) =>
        {
            check_pair(index, Source::Output, &new, &policy, &args)?;
        }
        (Some(old), Some(input), Some(output)) => {
            let from = check_pair(input, Source::Input, &old, &policy, &args)?;
            let to = check_pair(output, Source::Output, &new, &policy, &args)?;
            if from != to || old.capacity != new.capacity {
                return Err(RnaError::Transition);
            }
            match (
                old.checkpoint.channel_state_type,
                new.checkpoint.channel_state_type,
            ) {
                (None, None) => same_sequence_successor(&old, &new, false)?,
                (None, Some(_)) if wallet(&old.owner) => {
                    bind_channel(&new, Source::Output, &policy, &args)?
                }
                (Some(_), None) if wallet(&new.owner) => {
                    bind_channel(&old, Source::Input, &policy, &args)?
                }
                _ => return Err(RnaError::Owner),
            }
        }
        (Some(old), None, None) => {
            let dep = required_type(Source::CellDep, &args.spore_identity)?;
            check_pair(dep, Source::CellDep, &old, &policy, &args)?;
            if old.capacity != new.capacity {
                return Err(RnaError::Transition);
            }
            same_sequence_successor(&old, &new, true)?;
        }
        _ => return Err(RnaError::Pair),
    }
    Ok(())
}

pub fn verify_mutant(args: &[&[u8]], rna_elf: &[u8; 32]) -> Result<()> {
    let (rule, input, output) = match SporeCall::parse(args)? {
        SporeCall::Create => return Ok(()),
        SporeCall::Mint { rule, output } => (rule, None, output),
        SporeCall::Transfer {
            rule,
            input,
            output,
        } => (rule, Some(input), output),
    };
    let tag = SporePairTag::parse(&fixed_data::<{ PAIRED_SPORE_DATA_LEN + 32 }>(
        output,
        Source::Output,
    )?)?;
    let (policy, actual_rule) = verified_policy(&tag.policy)?;
    let tag = spore_data(output, Source::Output, &policy, &tag.policy)?;
    if rule != actual_rule {
        return Err(RnaError::Deployment);
    }
    let spore_identity = load_cell_type_hash(output, Source::Output)
        .map_err(sys)?
        .ok_or(RnaError::Pair)?;
    let rna_args = RnaArgs {
        spore_identity,
        policy: tag.policy,
    };
    let companion = script_for(rna_elf, DATA1, &rna_args.encode());
    let hash = companion.calc_script_hash().unpack();
    required_type(Source::Output, &hash)?;
    if let Some(input) = input {
        if load_cell_type_hash(input, Source::Input).map_err(sys)? != Some(spore_identity) {
            return Err(RnaError::Pair);
        }
        required_type(Source::Input, &hash)?;
    } else if find_type(Source::Input, &hash)?.is_some() {
        return Err(RnaError::Pair);
    }
    Ok(())
}
