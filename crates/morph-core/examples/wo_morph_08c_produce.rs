//! Construct the research lifecycle from explicit synthetic cells, then replay
//! the serialized transactions in an independent VM context. Never reads or
//! copies vm-fixtures.json. No RPC, broadcast, or real-asset authorization.
#![allow(dead_code, unused_imports)]
#[path = "../tests/contract_scripts.rs"]
mod contract_scripts;

use std::{env, fs, path::PathBuf};

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args_os().skip(1);
    let mut seed = None;
    let mut context_path: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
    let mut context_output: Option<PathBuf> = None;
    while let Some(flag) = args.next() {
        let value = args.next().ok_or("missing value after option")?;
        match flag.to_str() {
            Some("--seed") => {
                seed = Some(value.to_str().ok_or("seed is not UTF-8")?.parse::<u64>()?)
            }
            Some("--context") => context_path = Some(value.into()),
            Some("--out") => output = Some(value.into()),
            Some("--context-out") => context_output = Some(value.into()),
            _ => return Err(format!("unknown argument {flag:?}").into()),
        }
    }
    if seed.is_some() && context_path.is_some() {
        return Err("choose --seed OR --context".into());
    }
    let output = output.ok_or("--out is required")?;
    let supplied = if let Some(path) = context_path {
        let input: serde_json::Value = serde_json::from_slice(&fs::read(path)?)?;
        Some(serde_json::from_value::<contract_scripts::SeedContext>(
            input.get("context").cloned().unwrap_or(input),
        )?)
    } else {
        None
    };
    // Nothing is written until fresh construction and all replay checks pass.
    let bundle = contract_scripts::produce_wo_morph_08c(seed.unwrap_or(1), supplied);
    if let Some(path) = context_output {
        fs::write(path, serde_json::to_vec_pretty(&bundle["context"])?)?;
    }
    fs::write(&output, serde_json::to_vec_pretty(&bundle)?)?;
    eprintln!(
        "constructed and replayed {} transactions: {}",
        bundle["transactions"].as_array().unwrap().len(),
        output.display()
    );
    Ok(())
}
fn main() {
    if let Err(error) = run() {
        eprintln!("offline producer: {error}");
        std::process::exit(1);
    }
}
