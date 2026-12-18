#![cfg_attr(target_arch = "riscv64", no_std)]
#![cfg_attr(target_arch = "riscv64", no_main)]
#![forbid(unsafe_code)]

#[cfg(target_arch = "riscv64")]
use morph_script_common::{spore_rna, spore_rna_runtime};
#[cfg(target_arch = "riscv64")]
ckb_std::entry!(program_entry);
#[cfg(target_arch = "riscv64")]
ckb_std::default_alloc!();

#[cfg(target_arch = "riscv64")]
fn verify() -> spore_rna::Result<()> {
    let rna = spore_rna::lower_hex32(env!("MORPH_RNA_ELF_HASH").as_bytes())?;
    let args = ckb_std::env::argv();
    if args.len() != 5 {
        return Err(spore_rna::RnaError::Encoding);
    }
    spore_rna_runtime::verify_mutant(
        &[
            args[0].to_bytes(),
            args[1].to_bytes(),
            args[2].to_bytes(),
            args[3].to_bytes(),
            args[4].to_bytes(),
        ],
        &rna,
    )
}

#[cfg(target_arch = "riscv64")]
fn program_entry() -> i8 {
    verify().map_or_else(|error| error as i8, |()| 0)
}

#[cfg(not(target_arch = "riscv64"))]
fn main() {}
