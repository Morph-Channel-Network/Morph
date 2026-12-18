#![no_std]
#![forbid(unsafe_code)]

pub use morph_script_common::rna::market::*;
#[cfg(target_arch = "riscv64")]
mod runtime;
#[cfg(target_arch = "riscv64")]
pub use runtime::verify;
