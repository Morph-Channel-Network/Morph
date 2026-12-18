#![cfg_attr(target_arch = "riscv64", no_std)]
#![cfg_attr(target_arch = "riscv64", no_main)]
#![forbid(unsafe_code)]

#[cfg(target_arch = "riscv64")]
ckb_std::entry!(program_entry);
#[cfg(target_arch = "riscv64")]
ckb_std::default_alloc!();

#[cfg(target_arch = "riscv64")]
fn program_entry() -> i8 {
    morph_script_common::rna::runtime::apply::<morph_rna_policies::MeterPolicy>()
        .map_or_else(|error| error as i8, |()| 0)
}

#[cfg(not(target_arch = "riscv64"))]
fn main() {}
