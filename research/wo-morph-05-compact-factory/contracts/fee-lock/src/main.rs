#![no_std]
#![no_main]
#![forbid(unsafe_code)]
use ckb_std::{default_alloc, entry};
entry!(entrypoint);
default_alloc!();
use ckb_std::{
    ckb_constants::Source,
    ckb_types::prelude::*,
    high_level::{load_input_out_point, load_script, load_tx_hash, load_witness_args},
};
use morph_script_common::{blake2b256, verify_secp256k1_prehash};
const FEE_DOMAIN: &[u8] = b"CKB_MORPH_EXPERIMENTAL_ATOMIC_FACTORY_FEE_V1";
fn entrypoint() -> i8 {
    match run() {
        Ok(()) => 0,
        Err(code) => code,
    }
}
fn run() -> Result<(), i8> {
    let script = load_script().map_err(|_| -1i8)?;
    let args = script.args().raw_data();
    if args.len() != 33 {
        return Err(-2);
    }
    let point = load_input_out_point(0, Source::GroupInput).map_err(|_| -3i8)?;
    if load_input_out_point(1, Source::GroupInput).is_ok() {
        return Err(-4);
    }
    let tx_hash = load_tx_hash().map_err(|_| -5i8)?;
    let digest = blake2b256(&[FEE_DOMAIN, tx_hash.as_slice(), point.as_slice()]);
    let witness = load_witness_args(0, Source::GroupInput).map_err(|_| -6i8)?;
    let signature = witness.input_type().to_opt().ok_or(-7i8)?.raw_data();
    if signature.len() != 64 {
        return Err(-8);
    }
    verify_secp256k1_prehash(&args[..33], &signature, &digest).map_err(|_| -9i8)?;
    Ok(())
}
