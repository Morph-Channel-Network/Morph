//! MORPHRN2 uses the Spore v3 invocation and immutable deployment checks.
//! Finish every core check before handing control to the pinned program.
use super::*;
use crate::spore_rna::{PAIRED_SPORE_DATA_LEN, SporeCall, SporePairTag, lower_hex32};
use crate::spore_rna_runtime::{
    find_type, fixed_data, immutable_elf_dependency, required_type, script_for, script_matches,
    typed_deployment,
};
use ckb_std::{
    ckb_constants::Source,
    ckb_types::{core::ScriptHashType, packed::WitnessArgs, prelude::*},
    error::SysError,
    high_level::{
        exec_cell, load_cell_capacity, load_cell_lock_hash, load_cell_type, load_cell_type_hash,
        load_input, load_script,
    },
};
const TYPE: u8 = 1;
const DATA1: u8 = 2;

fn shape(_: SysError) -> RnaError {
    RnaError::Shape
}

fn deployment(id: &Hash) -> Result<(Manifest, usize)> {
    let dep = immutable_elf_dependency(id)?;
    let manifest = Manifest::parse(&fixed_data::<MANIFEST_LEN>(dep, Source::CellDep)?)?;
    let native = manifest.native;
    typed_deployment(&native.spore_type, &native.spore_elf)?;
    typed_deployment(&native.mutant_type, &native.mutant_elf)?;
    let rule = script_for(&native.mutant_type, TYPE, &native.rule_id);
    let index = typed_deployment(&rule.calc_script_hash().unpack(), &native.rule_elf)?;
    Ok((manifest, index))
}

fn tag(index: usize, source: Source) -> Result<SporePairTag> {
    SporePairTag::parse(&fixed_data::<{ PAIRED_SPORE_DATA_LEN + 32 }>(
        index, source,
    )?)
}

fn spore(
    index: usize,
    source: Source,
    manifest: &Manifest,
    args: &RnaArgs,
) -> Result<SporePairTag> {
    let script = load_cell_type(index, source)
        .map_err(shape)?
        .ok_or(RnaError::Pair)?;
    let data = tag(index, source)?;
    if !script_matches(&script, &manifest.native.spore_type, TYPE)
        || script.args().raw_data().len() != 32
        || data.rule_id != manifest.native.rule_id
        || data.policy != args.policy
    {
        return Err(RnaError::Pair);
    }
    Ok(data)
}

struct Side {
    checkpoint: Checkpoint,
    capacity: u64,
    owner: Hash,
}

fn side(source: Source) -> Result<Option<Side>> {
    let capacity = match load_cell_capacity(0, source) {
        Err(SysError::IndexOutOfBound) => return Ok(None),
        v => v.map_err(shape)?,
    };
    if load_cell_capacity(1, source) != Err(SysError::IndexOutOfBound) {
        return Err(RnaError::Shape);
    }
    Ok(Some(Side {
        capacity,
        owner: load_cell_lock_hash(0, source).map_err(shape)?,
        checkpoint: Checkpoint::parse(&fixed_data::<CHECKPOINT_LEN>(0, source)?)?,
    }))
}

fn pair(
    index: usize,
    source: Source,
    rna: &Side,
    manifest: &Manifest,
    args: &RnaArgs,
) -> Result<SporePairTag> {
    if load_cell_lock_hash(index, source).map_err(shape)? != rna.owner {
        return Err(RnaError::Owner);
    }
    spore(index, source, manifest, args)
}

fn arguments() -> Result<RnaArgs> {
    let script = load_script().map_err(shape)?;
    if script.hash_type().as_slice() != [DATA1] {
        return Err(RnaError::Deployment);
    }
    RnaArgs::parse(&script.args().raw_data())
}

fn witness() -> Result<ckb_std::ckb_types::bytes::Bytes> {
    // Bounded before Molecule parsing, including room for the input lock.
    let mut bytes = [0u8; MAX_EVENT + 2048];
    let n = ckb_std::syscalls::load_witness(&mut bytes, 0, 0, Source::GroupInput).map_err(shape)?;
    let raw = bytes.get(..n).ok_or(RnaError::Encoding)?;
    let args = WitnessArgs::from_slice(raw).map_err(|_| RnaError::Encoding)?;
    let field = args.input_type().to_opt().ok_or(RnaError::Encoding)?;
    Ok(field.raw_data())
}

pub fn verify() -> Result<()> {
    let args = arguments()?;
    let (manifest, _) = deployment(&args.policy)?;
    let old = side(Source::GroupInput)?;
    let new = side(Source::GroupOutput)?.ok_or(RnaError::Pair)?;
    let input = find_type(Source::Input, &args.spore_identity)?;
    let output = find_type(Source::Output, &args.spore_identity)?;
    if old.as_ref().is_some_and(|v| v.capacity != new.capacity) {
        return Err(RnaError::Pair);
    }
    match (old, input, output) {
        (None, None, Some(i)) => {
            pair(i, Source::Output, &new, &manifest, &args)?;
            if new.checkpoint != Checkpoint::genesis(&args, new.checkpoint.state_root) {
                return Err(RnaError::Transition);
            }
        }
        (Some(old), Some(i), Some(j)) => {
            // A paired move cannot silently change history. Both input
            // locks run under CKB consensus even when the owner changes.
            if pair(i, Source::Input, &old, &manifest, &args)?
                != pair(j, Source::Output, &new, &manifest, &args)?
                || old.checkpoint != new.checkpoint
                || load_cell_capacity(i, Source::Input).map_err(shape)?
                    != load_cell_capacity(j, Source::Output).map_err(shape)?
            {
                return Err(RnaError::Transition);
            }
            return Ok(());
        }
        (Some(old), None, None) => {
            let dep = required_type(Source::CellDep, &args.spore_identity)?;
            pair(dep, Source::CellDep, &old, &manifest, &args)?;
            if old.owner != new.owner {
                return Err(RnaError::Owner);
            }
            let bytes = witness()?;
            let event = Event::parse(&bytes)?;
            if old.checkpoint.successor(&args, event)? != new.checkpoint {
                return Err(RnaError::Transition);
            }
            let point = load_input(0, Source::GroupInput)
                .map_err(shape)?
                .previous_output();
            new.checkpoint.authorize(
                &args,
                point.as_slice().try_into().map_err(|_| RnaError::Shape)?,
                manifest.verification,
                event.evidence,
            )?;
        }
        _ => return Err(RnaError::Pair),
    }
    // exec replaces this VM. A missing program or failed exec is fatal.
    immutable_elf_dependency(&manifest.program)?;
    match exec_cell(&manifest.program, ScriptHashType::Data1, &[]) {
        Err(_) => Err(RnaError::Deployment),
        Ok(never) => match never {},
    }
}

/// Policy entry. Read the same group as the Type after exec. Never rely
/// on the caller supplying a decoded state or a suggested program ID.
pub fn apply<P: Policy>() -> Result<()> {
    let args = arguments()?;
    match side(Source::GroupInput)? {
        None => {
            let initial = side(Source::GroupOutput)?.ok_or(RnaError::Pair)?;
            if initial.checkpoint.state_root != P::initial(&args) {
                return Err(RnaError::Transition);
            }
            Ok(())
        }
        Some(old) => P::validate(&args, old.checkpoint, Event::parse(&witness()?)?),
    }
}

/// Native Spore v3 invokes this rule. Pin the core by its Data1 code
/// hash, never by a program supplied in a transaction witness.
pub fn mutant(core_hex: &str) -> Result<()> {
    let argv = ckb_std::env::argv();
    if argv.len() != 5 {
        return Err(RnaError::Encoding);
    }
    let call = SporeCall::parse(&[
        argv[0].to_bytes(),
        argv[1].to_bytes(),
        argv[2].to_bytes(),
        argv[3].to_bytes(),
        argv[4].to_bytes(),
    ])?;
    let (rule, input, output) = match call {
        SporeCall::Create => return Ok(()),
        SporeCall::Mint { rule, output } => (rule, None, output),
        SporeCall::Transfer {
            rule,
            input,
            output,
        } => (rule, Some(input), output),
    };
    let policy = tag(output, Source::Output)?.policy;
    let (manifest, index) = deployment(&policy)?;
    if rule != index {
        return Err(RnaError::Deployment);
    }
    let spore_identity = load_cell_type_hash(output, Source::Output)
        .map_err(shape)?
        .ok_or(RnaError::Pair)?;
    let args = RnaArgs {
        spore_identity,
        policy,
    };
    spore(output, Source::Output, &manifest, &args)?;
    let ty = script_for(&lower_hex32(core_hex.as_bytes())?, DATA1, &args.encode());
    let hash = ty.calc_script_hash().unpack();
    required_type(Source::Output, &hash)?;
    if let Some(i) = input {
        if load_cell_type_hash(i, Source::Input).map_err(shape)? != Some(spore_identity) {
            return Err(RnaError::Pair);
        }
        required_type(Source::Input, &hash)?;
    } else if find_type(Source::Input, &hash)?.is_some() {
        return Err(RnaError::Pair);
    }
    Ok(())
}

#[cfg(feature = "rna-growth")]
pub mod channel;
