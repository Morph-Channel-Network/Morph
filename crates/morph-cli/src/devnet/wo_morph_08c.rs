use super::*;
use anyhow::{Context, bail, ensure};
use ckb_types::packed::{CellOutput, OutPoint, Transaction};
use clap::Subcommand;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    fs,
    path::{Path, PathBuf},
    process::Command,
    thread,
};

#[derive(Debug, Subcommand)]
pub enum CommandArgs {
    /// Resolve required seed OutPoints from local canonical RPC cells and run the producer.
    Prepare {
        #[arg(long)]
        template_context: PathBuf,
        #[arg(long)]
        outpoints: PathBuf,
        #[arg(long)]
        context_out: PathBuf,
        #[arg(long)]
        bundle_out: PathBuf,
        #[arg(long, default_value = ".")]
        repo_root: PathBuf,
        #[arg(long)]
        toolchain: Option<String>,
    },
    /// Independently validate the bundle and recheck its required cells against local RPC.
    Verify {
        #[arg(long)]
        bundle: PathBuf,
    },
    /// Write a capacity and deployment identity request for research admission review.
    AdmissionRequest {
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long, default_value = "release/factory-preproduction/envelope.json")]
        envelope: PathBuf,
        #[arg(long, default_value = "target/riscv64imac-unknown-none-elf/release")]
        contracts_dir: PathBuf,
    },
    /// Submit sequentially after exact request admission and wait for canonical commitment.
    Execute {
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long)]
        admission: PathBuf,
        #[arg(long, default_value = "release/factory-preproduction/envelope.json")]
        envelope: PathBuf,
        #[arg(long, default_value = "target/riscv64imac-unknown-none-elf/release")]
        contracts_dir: PathBuf,
        #[arg(long, default_value_t = 1)]
        mine_blocks: u64,
        #[arg(long, default_value_t = 180)]
        timeout_secs: u64,
    },
}

pub fn run(rpc: &CkbRpcClient, command: CommandArgs) -> Result<()> {
    ensure_local_rpc(rpc)?;
    ensure!(
        rpc.chain_info()?.chain == "ckb_dev",
        "WO-MORPH-08C runner requires a CKB dev chain"
    );
    match command {
        CommandArgs::Prepare {
            template_context,
            outpoints,
            context_out,
            bundle_out,
            repo_root,
            toolchain,
        } => prepare(
            rpc,
            &template_context,
            &outpoints,
            &context_out,
            &bundle_out,
            &repo_root,
            toolchain.as_deref(),
        ),
        CommandArgs::Verify { bundle } => {
            verify(rpc, &bundle)?;
            println!("PASS: native seed cells are canonical and all 14 transactions replay");
            Ok(())
        }
        CommandArgs::AdmissionRequest {
            bundle,
            output,
            envelope,
            contracts_dir,
        } => {
            verify(rpc, &bundle)?;
            let request = admission_request(&read_json(&bundle)?)?;
            let digest = request_digest(&request)?;
            let policy_identity =
                crate::preproduction::review_admission_identity(&envelope, &contracts_dir)?;
            fs::write(
                &output,
                serde_json::to_vec_pretty(&json!({
                    "schema": "morph.wo_morph_08c.admission_request.v1",
                    "request_sha256": digest,
                "policy_identity": format!("0x{}", hex::encode(policy_identity)),
                    "request": request,
                }))?,
            )?;
            println!("admission request written to {}", output.display());
            Ok(())
        }
        CommandArgs::Execute {
            bundle,
            admission,
            envelope,
            contracts_dir,
            mine_blocks,
            timeout_secs,
        } => {
            ensure!(
                mine_blocks > 0,
                "execution requires at least one local devnet block per transaction"
            );
            ensure!(timeout_secs > 0, "commit timeout must be positive");
            let value = read_json(&bundle)?;
            verify_value(rpc, &value)?;
            let request = admission_request(&value)?;
            let policy_identity =
                crate::preproduction::verify_admission_identity(&envelope, &contracts_dir)?;
            let envelope_value = read_json(&envelope)?;
            ensure!(
                envelope_value["factory"]["participant_count"] == 3,
                "research policy must admit exactly three Factory members"
            );
            ensure!(
                envelope_value["factory"]["asset_scope"] == "plain_ckb_only",
                "research policy must be CKB-only"
            );
            ensure!(
                envelope_value["real_assets_allowed"] == false,
                "research policy permits real assets"
            );
            let maximum_capacity = request["transactions"]
                .as_array()
                .context("request transactions missing")?
                .iter()
                .filter_map(|tx| tx["input_capacity_shannons"].as_u64())
                .max()
                .unwrap_or(0);
            ensure!(
                envelope_value["factory"]["max_capacity_shannons"]
                    .as_u64()
                    .unwrap_or(0)
                    >= maximum_capacity,
                "research policy capacity is below the constructed lifecycle maximum"
            );
            authorize_exact_request(&request, &read_json(&admission)?, &policy_identity)?;
            execute(rpc, &value, mine_blocks, Duration::from_secs(timeout_secs))
        }
    }
}

fn ensure_local_rpc(rpc: &CkbRpcClient) -> Result<()> {
    let url = url::Url::parse(rpc.endpoint()).context("invalid CKB RPC URL")?;
    let host = url.host_str().unwrap_or_default();
    ensure!(
        matches!(host, "localhost" | "127.0.0.1" | "::1"),
        "WO-MORPH-08C runner only accepts a local CKB devnet RPC endpoint"
    );
    Ok(())
}

fn prepare(
    rpc: &CkbRpcClient,
    template_path: &Path,
    outpoints_path: &Path,
    context_path: &Path,
    bundle_path: &Path,
    repo_root: &Path,
    toolchain: Option<&str>,
) -> Result<()> {
    let mut template = read_json(template_path)?;
    let supplied = read_json(outpoints_path)?;
    let cells = template["cells"]
        .as_array_mut()
        .context("template context has no cells")?;
    let supplied_cells = supplied["cells"]
        .as_array()
        .context("outpoint file has no cells")?;
    ensure!(
        cells.len() == supplied_cells.len(),
        "outpoint inventory does not match the producer inventory"
    );
    let mut seen = HashSet::new();
    for (ordinal, (cell, point)) in cells.iter_mut().zip(supplied_cells).enumerate() {
        ensure!(
            cell["kind"] == point["kind"],
            "seed kind mismatch at cell {ordinal}"
        );
        if let Some(encoded) = point["outpoint_hex"].as_str() {
            cell["outpoint_hex"] = json!(encoded);
        }
        let decoded = decode_point(
            cell["outpoint_hex"]
                .as_str()
                .context("seed OutPoint missing")?,
        )?;
        ensure!(
            seen.insert(decoded.clone()),
            "duplicate supplied OutPoint at cell {ordinal}"
        );
        if cell["required_by_lifecycle"] != true {
            continue;
        }
        let resolved =
            super::load_canonical_live_cell(rpc, decoded.clone()).with_context(|| {
                format!("required native seed cell {ordinal} is missing, spent, or noncanonical")
            })?;
        cell["output_hex"] = json!(hex::encode(resolved.output.as_slice()));
        cell["data_hex"] = json!(hex::encode(resolved.data));
    }
    let genesis = rpc
        .genesis_block_hash()?
        .context("local CKB node has no genesis block")?;
    template["genesis_hash"] = json!(genesis.0.as_slice());
    fs::write(context_path, serde_json::to_vec_pretty(&template)?)?;
    let mut command = Command::new("cargo");
    if let Some(toolchain) = toolchain {
        command.env("RUSTUP_TOOLCHAIN", toolchain);
    }
    let status = command
        .current_dir(repo_root)
        .args([
            "run",
            "--locked",
            "--offline",
            "-p",
            "morph-core",
            "--example",
            "wo-morph-08c-produce",
            "--",
        ])
        .arg("--context")
        .arg(context_path)
        .arg("--out")
        .arg(bundle_path)
        .status()
        .context("failed to start the existing WO-MORPH-08C producer")?;
    ensure!(status.success(), "existing 14-transaction producer failed");
    verify(rpc, bundle_path)?;
    Ok(())
}

fn verify(rpc: &CkbRpcClient, path: &Path) -> Result<()> {
    verify_value(rpc, &read_json(path)?)
}

fn verify_value(rpc: &CkbRpcClient, bundle: &Value) -> Result<()> {
    ensure!(
        bundle["schema"] == "morph.wo_morph_08c.offline_lifecycle.v1",
        "unsupported lifecycle bundle schema"
    );
    let context = &bundle["context"];
    let genesis = rpc
        .genesis_block_hash()?
        .context("local CKB node has no genesis block")?;
    ensure!(
        context["genesis_hash"] == json!(genesis.0.as_slice()),
        "bundle belongs to another CKB genesis"
    );
    let cells = context["cells"]
        .as_array()
        .context("bundle context has no cells")?;
    let mut ledger = super::wo_morph_08c_resolved_validation::LifecycleCells::default();
    let mut seen = HashSet::new();
    for cell in cells {
        let point = decode_point(
            cell["outpoint_hex"]
                .as_str()
                .context("seed OutPoint missing")?,
        )?;
        let output = decode_output(cell["output_hex"].as_str().context("seed output missing")?)?;
        let data = Bytes::from(hex::decode(
            cell["data_hex"].as_str().context("seed data missing")?,
        )?);
        ensure!(seen.insert(point.clone()), "duplicate seed OutPoint");
        if cell["required_by_lifecycle"] == true {
            let live = super::load_canonical_live_cell(rpc, point.clone())
                .context("required lifecycle seed cell is no longer canonical and live")?;
            ensure!(
                live.output == output && live.data == data,
                "live seed cell changed since construction"
            );
        }
        match cell["kind"].as_str() {
            Some("funding") => ledger
                .insert_funding(point, output, data)
                .map_err(anyhow::Error::msg)?,
            Some("code") => ledger
                .insert_dependency(point, output, data)
                .map_err(anyhow::Error::msg)?,
            _ => bail!("unknown seed cell kind"),
        }
    }
    let transactions = bundle["transactions"]
        .as_array()
        .context("bundle has no transactions")?;
    ensure!(
        transactions.len() == 14,
        "expected the existing 14-transaction lifecycle"
    );
    for transaction in transactions {
        let packed = decode_hex(
            transaction["packed_transaction_hex"]
                .as_str()
                .context("packed transaction missing")?,
        )?;
        let expected_hash = transaction["raw_transaction_hash"]
            .as_str()
            .context("raw transaction hash missing")?;
        let tx = Transaction::from_slice(&packed)?.into_view();
        ensure!(
            format!("0x{}", hex::encode(tx.hash().as_slice())) == expected_hash,
            "transaction hash does not match packed transaction"
        );
        let fee = transaction["expected_fee_shannons"]
            .as_str()
            .context("expected fee missing")?
            .parse::<u64>()?;
        ledger.apply(&packed, fee).map_err(anyhow::Error::msg)?;
    }
    Ok(())
}

fn admission_request(bundle: &Value) -> Result<Value> {
    let context = &bundle["context"];
    let mut capacities = HashMap::<OutPoint, u64>::new();
    let mut script_identities = BTreeSet::<(String, String, String)>::new();
    for cell in context["cells"]
        .as_array()
        .context("context cells missing")?
    {
        let point = decode_point(cell["outpoint_hex"].as_str().context("OutPoint missing")?)?;
        let output = decode_output(cell["output_hex"].as_str().context("output missing")?)?;
        capacities.insert(point, output.capacity().unpack());
        collect_script_identities(&output, &mut script_identities);
    }
    let mut transactions = Vec::new();
    for entry in bundle["transactions"]
        .as_array()
        .context("transactions missing")?
    {
        let bytes = decode_hex(
            entry["packed_transaction_hex"]
                .as_str()
                .context("packed transaction missing")?,
        )?;
        let tx = Transaction::from_slice(&bytes)?.into_view();
        let mut input_capacity = 0u64;
        for input in tx.inputs().into_iter() {
            input_capacity = input_capacity
                .checked_add(
                    *capacities
                        .get(&input.previous_output())
                        .context("input capacity is unresolved")?,
                )
                .context("input capacity overflow")?;
        }
        let mut output_capacity = 0u64;
        for (index, output) in tx.outputs().into_iter().enumerate() {
            let capacity: u64 = output.capacity().unpack();
            output_capacity = output_capacity
                .checked_add(capacity)
                .context("output capacity overflow")?;
            collect_script_identities(&output, &mut script_identities);
            capacities.insert(OutPoint::new(tx.hash(), index as u32), capacity);
        }
        transactions.push(json!({
            "name": entry["name"],
            "raw_transaction_hash": entry["raw_transaction_hash"],
            "fee_shannons": entry["expected_fee_shannons"],
            "input_capacity_shannons": input_capacity,
            "output_capacity_shannons": output_capacity,
        }));
    }
    let deployments: Vec<_> = context["cells"]
        .as_array()
        .context("context cells missing")?
        .iter()
        .filter(|cell| {
            cell["kind"] == "code"
                && cell["required_by_lifecycle"] == true
                && cell["data_hex"]
                    .as_str()
                    .is_some_and(|data| data.starts_with("7f454c46"))
        })
        .map(|cell| -> Result<Value> {
            let data = ckb_types::bytes::Bytes::from(hex::decode(
                cell["data_hex"]
                    .as_str()
                    .context("deployment data missing")?,
            )?);
            let data_hash = format!(
                "0x{}",
                hex::encode(CellOutput::calc_data_hash(&data).as_slice())
            );
            let identities: Vec<_> = script_identities
                .iter()
                .filter(|(code_hash, _, _)| code_hash == &data_hash)
                .map(|(_, hash_type, script_hash)| {
                    json!({
                        "code_hash": data_hash,
                        "hash_type": hash_type,
                        "script_hash": script_hash,
                    })
                })
                .collect();
            ensure!(
                !identities.is_empty(),
                "required ELF deployment has no constructed executable script identity"
            );
            Ok(json!({
                "outpoint_hex": cell["outpoint_hex"],
                "elf_data_hash": data_hash,
                "script_identities": identities,
            }))
        })
        .collect::<Result<_>>()?;
    Ok(json!({
        "schema": "morph.wo_morph_08c.research_admission.v1",
        "genesis_hash": context["genesis_hash"],
        "transactions": transactions,
        "deployments": deployments,
    }))
}

fn collect_script_identities(
    output: &CellOutput,
    identities: &mut BTreeSet<(String, String, String)>,
) {
    for script in std::iter::once(output.lock()).chain(output.type_().to_opt()) {
        let code_hash = format!("0x{}", hex::encode(script.code_hash().as_slice()));
        let hash_type = match script
            .hash_type()
            .as_slice()
            .first()
            .copied()
            .unwrap_or_default()
        {
            0 => "data".to_owned(),
            2 => "data1".to_owned(),
            value => format!("0x{value:02x}"),
        };
        let script_hash = format!("0x{}", hex::encode(script.calc_script_hash().as_slice()));
        identities.insert((code_hash, hash_type, script_hash));
    }
}

fn request_digest(request: &Value) -> Result<String> {
    Ok(format!(
        "0x{}",
        hex::encode(Sha256::digest(serde_json::to_vec(request)?))
    ))
}

fn authorize_exact_request(
    request: &Value,
    admission: &Value,
    policy_identity: &[u8; 32],
) -> Result<()> {
    ensure!(
        admission["schema"] == "morph.wo_morph_08c.research_authorization.v1",
        "unsupported research authorization schema"
    );
    ensure!(
        admission["authorized"] == true,
        "broadcast is not authorized"
    );
    ensure!(
        admission["request_sha256"] == request_digest(request)?,
        "authorization does not match the exact constructed request"
    );
    ensure!(
        admission["policy_identity"] == format!("0x{}", hex::encode(policy_identity)),
        "authorization does not match the verified local admission policy and deployment manifest"
    );
    ensure!(
        admission["reviewer"]
            .as_str()
            .is_some_and(|value| !value.trim().is_empty()),
        "reviewer identity missing"
    );
    let expiry = admission["expires_at_unix"]
        .as_u64()
        .context("authorization expiry missing")?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    ensure!(now <= expiry, "research authorization expired");
    Ok(())
}

fn execute(rpc: &CkbRpcClient, bundle: &Value, mine_blocks: u64, timeout: Duration) -> Result<()> {
    for entry in bundle["transactions"]
        .as_array()
        .context("transactions missing")?
    {
        let bytes = decode_hex(
            entry["packed_transaction_hex"]
                .as_str()
                .context("packed transaction missing")?,
        )?;
        let tx = Transaction::from_slice(&bytes)?.into_view();
        let candidate_height = rpc.tip_header()?.number_value()?.saturating_add(1);
        super::verify_native_lifecycle_maturity(rpc, &tx, candidate_height)?;
        for input in tx.inputs().into_iter() {
            super::load_canonical_live_cell(rpc, input.previous_output())
                .context("required transaction input is not canonically live")?;
        }
        for dep in tx.cell_deps().into_iter() {
            super::load_canonical_live_cell(rpc, dep.out_point())
                .context("required transaction dependency is not canonically live")?;
        }
        let hash = tx.hash();
        let sent = rpc.send_transaction(tx.data().into())?;
        ensure!(
            sent == H256::from(hash.clone()),
            "node returned a different transaction hash"
        );
        for _ in 0..mine_blocks {
            rpc.generate_block()?;
        }
        let started = Instant::now();
        loop {
            if rpc.canonical_confirmation_height(sent.clone())?.is_some() {
                break;
            }
            let status = rpc.transaction(sent.clone())?;
            if status.tx_status.status == Status::Rejected {
                bail!(
                    "{} was rejected by CKB: {}",
                    entry["name"],
                    status.tx_status.reason.unwrap_or_default()
                );
            }
            ensure!(
                started.elapsed() < timeout,
                "{} did not reach canonical commitment before timeout",
                entry["name"]
            );
            thread::sleep(Duration::from_millis(500));
        }
        println!(
            "committed {} {}",
            entry["name"], entry["raw_transaction_hash"]
        );
    }
    Ok(())
}

fn read_json(path: &Path) -> Result<Value> {
    serde_json::from_slice(
        &fs::read(path).with_context(|| format!("cannot read {}", path.display()))?,
    )
    .with_context(|| format!("invalid JSON in {}", path.display()))
}

fn decode_hex(value: &str) -> Result<Vec<u8>> {
    hex::decode(value.strip_prefix("0x").unwrap_or(value)).context("invalid hexadecimal field")
}

fn decode_point(value: &str) -> Result<OutPoint> {
    OutPoint::from_slice(&decode_hex(value)?).context("invalid packed OutPoint")
}

fn decode_output(value: &str) -> Result<CellOutput> {
    CellOutput::from_slice(&decode_hex(value)?).context("invalid packed CellOutput")
}

#[cfg(test)]
mod tests {
    use super::*;
    use ckb_types::{
        bytes::Bytes,
        core::TransactionBuilder,
        packed::{CellInput, Script},
    };

    fn admission_for(request: &Value, policy_identity: &[u8; 32]) -> Value {
        json!({
            "schema":"morph.wo_morph_08c.research_authorization.v1",
            "authorized":true,
            "reviewer":"research-reviewer",
            "expires_at_unix":u64::MAX,
            "request_sha256":request_digest(request).unwrap(),
            "policy_identity":format!("0x{}", hex::encode(policy_identity))
        })
    }

    #[test]
    fn execution_requires_authorization_for_exact_request() {
        let request = json!({"transactions":[{"capacity":100}]});
        let policy_identity = [3u8; 32];
        assert!(
            authorize_exact_request(
                &request,
                &admission_for(&request, &policy_identity),
                &policy_identity
            )
            .is_ok()
        );
        let mut changed = admission_for(&request, &policy_identity);
        changed["request_sha256"] = json!("0x00");
        assert!(authorize_exact_request(&request, &changed, &policy_identity).is_err());
        let mut denied = admission_for(&request, &policy_identity);
        denied["authorized"] = json!(false);
        assert!(authorize_exact_request(&request, &denied, &policy_identity).is_err());
        let mut expired = admission_for(&request, &policy_identity);
        expired["expires_at_unix"] = json!(0);
        assert!(authorize_exact_request(&request, &expired, &policy_identity).is_err());
        let mut wrong_policy = admission_for(&request, &policy_identity);
        wrong_policy["policy_identity"] = json!("0x00");
        assert!(authorize_exact_request(&request, &wrong_policy, &policy_identity).is_err());
    }

    #[test]
    fn admission_request_binds_capacities_and_executable_deployment_identity() {
        let code = Bytes::from_static(b"\x7fELF research deployment");
        let code_hash = CellOutput::calc_data_hash(&code);
        let script = Script::new_builder()
            .code_hash(code_hash.clone())
            .hash_type(ckb_types::core::ScriptHashType::Data1)
            .build();
        let funding_point = OutPoint::new([1u8; 32].pack(), 0);
        let deployment_point = OutPoint::new([2u8; 32].pack(), 0);
        let funding_output = CellOutput::new_builder()
            .capacity(1_000_000)
            .lock(Script::default())
            .build();
        let deployment_output = CellOutput::new_builder()
            .capacity(100_000)
            .lock(Script::default())
            .build();
        let transaction_output = CellOutput::new_builder()
            .capacity(990_000)
            .lock(script.clone())
            .build();
        let tx = TransactionBuilder::default()
            .input(CellInput::new(funding_point.clone(), 0))
            .output(transaction_output)
            .output_data(Bytes::new().pack())
            .build();
        let tx_data = tx.data();
        let bundle = json!({
            "context": {
                "genesis_hash": vec![1u8; 32],
                "cells": [
                    {
                        "kind": "funding",
                        "required_by_lifecycle": true,
                        "outpoint_hex": hex::encode(funding_point.as_slice()),
                        "output_hex": hex::encode(funding_output.as_slice()),
                        "data_hex": "",
                    },
                    {
                        "kind": "code",
                        "required_by_lifecycle": true,
                        "outpoint_hex": hex::encode(deployment_point.as_slice()),
                        "output_hex": hex::encode(deployment_output.as_slice()),
                        "data_hex": hex::encode(&code),
                    }
                ]
            },
            "transactions": [{
                "name": "admission-test",
                "raw_transaction_hash": format!("0x{}", hex::encode(tx.hash().as_slice())),
                "packed_transaction_hex": hex::encode(tx_data.as_slice()),
                "expected_fee_shannons": "10000"
            }]
        });

        let request = admission_request(&bundle).unwrap();
        assert_eq!(
            request["transactions"][0]["input_capacity_shannons"],
            1_000_000
        );
        assert_eq!(
            request["transactions"][0]["output_capacity_shannons"],
            990_000
        );
        assert_eq!(
            request["deployments"][0]["outpoint_hex"],
            hex::encode(deployment_point.as_slice())
        );
        assert_eq!(
            request["deployments"][0]["elf_data_hash"],
            format!("0x{}", hex::encode(code_hash.as_slice()))
        );
        assert_eq!(
            request["deployments"][0]["script_identities"][0]["code_hash"],
            request["deployments"][0]["elf_data_hash"]
        );
        assert_eq!(
            request["deployments"][0]["script_identities"][0]["hash_type"],
            "data1"
        );
    }

    #[test]
    fn native_resolution_rejects_spent_and_missing_rpc_cells() {
        let point = OutPoint::new([4u8; 32].pack(), 0);
        let spent: ckb_jsonrpc_types::CellWithStatus =
            serde_json::from_value(json!({"status":"dead","cell":null})).unwrap();
        assert!(
            super::super::live_cell_details(point.clone(), spent)
                .err()
                .expect("spent cell must be rejected")
                .to_string()
                .contains("is not live")
        );
        let missing: ckb_jsonrpc_types::CellWithStatus =
            serde_json::from_value(json!({"status":"live","cell":null})).unwrap();
        assert!(
            super::super::live_cell_details(point, missing)
                .err()
                .expect("missing live cell data must be rejected")
                .to_string()
                .contains("did not return live cell data")
        );
    }

    #[test]
    fn native_runner_accepts_only_loopback_rpc_urls() {
        assert!(ensure_local_rpc(&CkbRpcClient::new("http://127.0.0.1:18114").unwrap()).is_ok());
        assert!(ensure_local_rpc(&CkbRpcClient::new("http://localhost:18114").unwrap()).is_ok());
        assert!(ensure_local_rpc(&CkbRpcClient::new("https://node.example/rpc").unwrap()).is_err());
    }
}
