#![cfg_attr(target_arch = "riscv64", no_std)]
#![cfg_attr(target_arch = "riscv64", no_main)]
#![forbid(unsafe_code)]

#[cfg(target_arch = "riscv64")]
ckb_std::entry!(program_entry);
#[cfg(target_arch = "riscv64")]
ckb_std::default_alloc!();

#[cfg(all(target_arch = "riscv64", not(feature = "growth")))]
use morph_script_common::rna::runtime as rules;
#[cfg(all(target_arch = "riscv64", feature = "growth"))]
use morph_script_common::rna::runtime::channel as rules;

#[cfg(target_arch = "riscv64")]
fn program_entry() -> i8 {
    rules::apply::<morph_rna_policies::LayoutPolicy>().map_or_else(|error| error as i8, |()| 0)
}

#[cfg(not(target_arch = "riscv64"))]
fn main() {}
