//! The same policy binary validates a batch at publication (spawn) and
//! paired delivery (exec). Both read the actual, bounded RNA witness.
use super::*;
use crate::rna::growth::{Batch, MAX_WITNESS};
use ckb_std::high_level::{decode_hex, encode_hex, load_input_out_point, spawn_cell};

pub fn batch(index: usize, source: Source) -> Result<Batch> {
    let mut bytes = [0u8; MAX_WITNESS];
    let n = ckb_std::syscalls::load_witness(&mut bytes, 0, index, source).map_err(shape)?;
    let raw = bytes.get(..n).ok_or(RnaError::Encoding)?;
    let args = WitnessArgs::from_slice(raw).map_err(|_| RnaError::Encoding)?;
    let field = args.input_type().to_opt().ok_or(RnaError::Encoding)?;
    let events = Batch::parse(&field.raw_data())?;
    if events.is_empty() {
        return Err(RnaError::Transition);
    }
    Ok(events)
}

fn authorized(
    args: &RnaArgs,
    opening: Checkpoint,
    events: &Batch,
    point: &[u8; 36],
) -> Result<(Checkpoint, Hash)> {
    let (manifest, _) = deployment(&args.policy)?;
    immutable_elf_dependency(&manifest.program)?;
    let latest = events.replay(args, opening, |_, event, next| {
        next.authorize(args, point, manifest.verification, event.evidence)
    })?;
    Ok((latest, manifest.program))
}

/// The parent market has authenticated the frozen pair against the
/// opening commitment. It supplies the actual resolved RNA dep outpoint.
pub fn preflight(
    args: &RnaArgs,
    opening: Checkpoint,
    events: &Batch,
    point: &[u8; 36],
    index: u8,
) -> Result<()> {
    let (_, program) = authorized(args, opening, events, point)?;
    let a = encode_hex(&args.encode());
    let h = encode_hex(&opening.encode());
    let i = encode_hex(&[index]);
    let pid = spawn_cell(
        &program,
        ScriptHashType::Data1,
        &[c"rna-publish-v1", &a, &h, &i],
        &[],
    )
    .map_err(shape)?;
    if ckb_std::syscalls::wait(pid).map_err(shape)? != 0 {
        return Err(RnaError::Transition);
    }
    Ok(())
}

pub fn verify() -> Result<()> {
    let args = arguments()?;
    let Some(old) = side(Source::GroupInput)? else {
        return super::verify();
    };
    let new = side(Source::GroupOutput)?.ok_or(RnaError::Pair)?;
    let Some(i) = find_type(Source::Input, &args.spore_identity)? else {
        return super::verify();
    };
    if old.checkpoint == new.checkpoint {
        return super::verify();
    }
    let j = required_type(Source::Output, &args.spore_identity)?;
    let (manifest, _) = deployment(&args.policy)?;
    if old.capacity != new.capacity
        || pair(i, Source::Input, &old, &manifest, &args)?
            != pair(j, Source::Output, &new, &manifest, &args)?
        || load_cell_capacity(i, Source::Input).map_err(shape)?
            != load_cell_capacity(j, Source::Output).map_err(shape)?
    {
        return Err(RnaError::Pair);
    }
    let events = batch(0, Source::GroupInput)?;
    let point = load_input_out_point(0, Source::GroupInput).map_err(shape)?;
    let (latest, program) = authorized(
        &args,
        old.checkpoint,
        &events,
        point.as_slice().try_into().map_err(|_| RnaError::Shape)?,
    )?;
    if latest != new.checkpoint {
        return Err(RnaError::Transition);
    }
    let a = encode_hex(&args.encode());
    let h = encode_hex(&old.checkpoint.encode());
    match exec_cell(
        &program,
        ScriptHashType::Data1,
        &[c"rna-delivery-v1", &a, &h],
    ) {
        Err(_) => Err(RnaError::Deployment),
        Ok(never) => match never {},
    }
}

pub fn apply<P: Policy>() -> Result<()> {
    let argv = ckb_std::env::argv();
    if argv.is_empty() {
        return super::apply::<P>();
    }
    let decode = |i: usize, n: usize| {
        let arg = argv.get(i).ok_or(RnaError::Encoding)?;
        if arg.to_bytes().len() != 2 * n || !arg.to_bytes().iter().all(u8::is_ascii_hexdigit) {
            return Err(RnaError::Encoding);
        }
        decode_hex(arg).map_err(shape)
    };
    let events = match (argv[0].to_bytes(), argv.len()) {
        (b"rna-publish-v1", 4) => batch(usize::from(decode(3, 1)?[0]), Source::Input)?,
        (b"rna-delivery-v1", 3) => batch(0, Source::GroupInput)?,
        _ => return Err(RnaError::Encoding),
    };
    let args = RnaArgs::parse(&decode(1, 64)?)?;
    let opening = Checkpoint::parse(&decode(2, CHECKPOINT_LEN)?)?;
    events.replay(&args, opening, |old, event, _| {
        P::validate(&args, old, event)
    })?;
    Ok(())
}
