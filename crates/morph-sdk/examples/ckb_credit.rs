//! Offline signed allocation review. No signing keys, Hub or node access.
use anyhow::{Context, Result, bail};
use morph_sdk::{
    credit::{ckb_allocation, verify_ckb_credit},
    packages::multi_asset_packages::read_package,
};
use std::{env, path::Path};

fn main() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let position = match args.as_slice() {
        [current] => ckb_allocation(&read_package(Path::new(current))?)?,
        [previous, current, lock, amount] => {
            let mut recipient = [0; 32];
            hex::decode_to_slice(
                lock.strip_prefix("0x").context("expected 0x script hash")?,
                &mut recipient,
            )?;
            verify_ckb_credit(
                &read_package(Path::new(previous))?,
                &read_package(Path::new(current))?,
                recipient,
                amount.parse()?,
            )?
        }
        _ => bail!("usage: ckb_credit CURRENT | PREVIOUS CURRENT RECIPIENT_LOCK_HASH SHANNONS"),
    };
    println!("{}", serde_json::to_string(&position)?);
    Ok(())
}
