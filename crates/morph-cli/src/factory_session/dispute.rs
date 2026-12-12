use super::*;
use crate::factory_packets::{
    FactoryDisputeReceipt, FactoryRightTerms, StoredFactoryDisputeCertificate,
    StoredFactoryDisputeProposal,
};
use anyhow::Context;

#[derive(Debug, Subcommand)]
pub(crate) enum DisputeSessionCommand {
    /// Propose a complete replacement of the existing ReserveClaim quantities.
    Propose {
        #[arg(long)]
        rights: PathBuf,
    },
    Accept {
        #[arg(long)]
        proposal: PathBuf,
    },
    /// Durably authorize the current proposal using this journal's member key.
    #[cfg(feature = "devnet")]
    Sign {
        #[arg(long)]
        rpc_url: String,
        #[arg(long = "private-key-file", env = "MORPH_CHANNEL_PRIVATE_KEY_FILE", hide_env_values = true, value_name = "PATH", value_parser = morph_key_input::secp256k1_file)]
        private_key: morph_key_input::SecretString,
    },
    AddSignature {
        #[arg(long)]
        signature: PathBuf,
    },
    /// Recover a saved local receipt without invoking the participant key.
    ExportReceipt {
        #[arg(long)]
        signing_digest: String,
        #[arg(long)]
        output: PathBuf,
    },
    /// Complete a reserved vote from another member's full certificate.
    Import {
        #[arg(long)]
        certificate: PathBuf,
    },
    /// Restore receipts from a canonical publication of a saved proposal.
    #[cfg(feature = "devnet")]
    ImportPublished {
        #[arg(long)]
        transaction_hash: String,
        #[arg(long)]
        rpc_url: String,
        #[arg(long, default_value_t = 1)]
        min_confirmations: u64,
    },
    /// Read the complete local allocation for a cooperative physical operation.
    CooperativeBase,
    /// Export the complete co-signed allocation and its proof data for recovery.
    Export {
        #[arg(long)]
        output: PathBuf,
    },
}

pub(super) fn run(
    path: &Path,
    session: &mut FactorySession,
    command: DisputeSessionCommand,
) -> Result<Value> {
    match command {
        DisputeSessionCommand::Propose { rights } => {
            let terms: Vec<FactoryRightTerms> = read_bounded_json(&rights, 1024 * 1024)?;
            let rights = terms
                .iter()
                .map(FactoryRightTerms::decode)
                .collect::<Result<_>>()?;
            let proposal = session.journal.propose_dispute(rights)?;
            session.save(path)?;
            Ok(serde_json::to_value(
                StoredFactoryDisputeProposal::from_core(&proposal),
            )?)
        }
        DisputeSessionCommand::Accept { proposal } => {
            let proposal: StoredFactoryDisputeProposal = read_bounded_json(&proposal, 1024 * 1024)?;
            session.journal.accept_dispute(proposal.decode()?)?;
            session.save(path)?;
            Ok(json!({"signing_digest":canonical_hex(&session.journal.pending_dispute_digest()?)}))
        }
        #[cfg(feature = "devnet")]
        DisputeSessionCommand::Sign {
            rpc_url,
            private_key,
        } => sign(path, session, &rpc_url, &private_key),
        DisputeSessionCommand::AddSignature { signature } => {
            let receipt: FactoryDisputeReceipt = read_bounded_json(&signature, 4096)?;
            let (digest, signature) = receipt.decode()?;
            let complete = session.journal.add_dispute_receipt(&digest, signature)?;
            session.save(path)?;
            Ok(json!({"complete":complete}))
        }
        DisputeSessionCommand::ExportReceipt {
            signing_digest,
            output,
        } => {
            let digest = hash(&signing_digest)?;
            let receipt = session.journal.local_dispute_receipt(&digest)?;
            let stored = FactoryDisputeReceipt::from_core(&digest, receipt);
            write_private_immutable(&output, &serde_json::to_vec_pretty(&stored)?)?;
            Ok(json!({"receipt":output}))
        }
        DisputeSessionCommand::Import { certificate } => {
            let package: StoredFactoryDisputeCertificate =
                read_bounded_json(&certificate, 1024 * 1024)?;
            let custody = session.journal.current().context("no observed Factory")?;
            let certificate = package.decode(custody, session.journal.members())?;
            let update = certificate.proposal.state()?.update_number();
            session.journal.import_dispute_certificate(certificate)?;
            session.save(path)?;
            Ok(json!({"complete":true,"update_number":update.to_string()}))
        }
        DisputeSessionCommand::CooperativeBase => {
            let base = session.journal.cooperative_base()?;
            let state =
                morph_script_common::factory_multi_asset::FactoryMultiAssetStateHeader::parse(base)
                    .map_err(morph_core::MultiAssetError::from)?;
            Ok(json!({
                "cooperative_base_hex":canonical_hex(base),
                "update_number":state.update_number().to_string(),
                "state_root":canonical_hex(state.state_root()),
            }))
        }
        #[cfg(feature = "devnet")]
        DisputeSessionCommand::ImportPublished {
            transaction_hash,
            rpc_url,
            min_confirmations,
        } => import_publication(
            path,
            session,
            &transaction_hash,
            &rpc_url,
            min_confirmations,
        ),
        DisputeSessionCommand::Export { output } => {
            let custody = session
                .journal
                .current()
                .ok_or_else(|| anyhow!("no observed Factory"))?;
            let certificate = session
                .journal
                .latest_dispute_certificate()?
                .ok_or_else(|| anyhow!("no complete Factory dispute certificate"))?;
            let stored = StoredFactoryDisputeCertificate::from_core(certificate, custody)?;
            write_private_immutable(&output, &serde_json::to_vec_pretty(&stored)?)?;
            Ok(
                json!({"certificate":output, "update_number":certificate.proposal.state()?.update_number().to_string()}),
            )
        }
    }
}

#[cfg(feature = "devnet")]
fn import_publication(
    path: &Path,
    session: &mut FactorySession,
    transaction_hash: &str,
    rpc_url: &str,
    depth: u64,
) -> Result<Value> {
    use morph_script_common::factory_multi_asset as wire;
    session.verify_admission_binding()?;
    let current = session.journal.current().context("no observed Factory")?;
    crate::factory_artifacts::validate_custody_artifacts(current, &session.contracts_dir)?;
    let endpoint = crate::multi_asset_session_chain::rpc_endpoint(rpc_url)?;
    let rpc = crate::rpc::CkbRpcClient::new(endpoint.as_str())?;
    let checkpoint = rpc.tip_header()?;
    let live = current.state()?;
    ensure!(
        rpc.genesis_block_hash()?
            .is_some_and(|genesis| genesis.0 == live.chain_id()),
        "Factory publication belongs to another canonical chain"
    );
    let (tx, inclusion) =
        crate::rpc::canonical_transaction(&rpc, hash(transaction_hash)?.into(), depth)?;
    let output = tx
        .raw()
        .outputs()
        .get(0)
        .context("publication has no Factory State output")?;
    ensure!(
        output
            .type_()
            .to_opt()
            .is_some_and(|ty| ty.as_slice() == current.state_type)
            && output.lock().as_slice() == current.state_lock
            && u64::from(output.capacity()) == current.state_carrier_capacity,
        "publication does not create this Factory authority"
    );
    let witness = tx
        .witnesses()
        .get(0)
        .context("publication witness is missing")?
        .raw_data();
    let witness = packed::WitnessArgs::from_slice(&witness)?;
    let frame = witness
        .input_type()
        .to_opt()
        .context("publication allocation frame is missing")?
        .raw_data();
    let frame =
        wire::FactoryMultiAssetStateWitness::parse(&frame).map_err(MultiAssetError::from)?;
    ensure!(
        frame.kind() == wire::FACTORY_STATE_WITNESS_PUBLISH_VOTE,
        "transaction is not a Factory vote publication"
    );
    let header = tx
        .raw()
        .outputs_data()
        .get(0)
        .context("Factory allocation header is missing")?
        .raw_data();
    let state =
        wire::FactoryMultiAssetStateHeader::parse(&header).map_err(MultiAssetError::from)?;
    frame
        .validate_header(&state)
        .map_err(MultiAssetError::from)?;
    let auth = frame.signatures().map_err(MultiAssetError::from)?;
    let mut signatures = Vec::new();
    for index in 0..usize::from(auth.count()) {
        signatures.push(FactoryParticipantSignature {
            participant: auth.participant(index).try_into()?,
            pubkey_sec1: auth.pubkey(index).to_vec(),
            signature: auth.signature(index).to_vec(),
        });
    }
    crate::devnet::factory_operator::verify_checkpoint(&rpc, &checkpoint)?;
    session
        .journal
        .import_dispute_publication(&header, signatures)?;
    session.save(path)?;
    Ok(
        json!({"complete":true,"update_number":state.update_number().to_string(),"inclusion":inclusion}),
    )
}

#[cfg(feature = "devnet")]
fn sign(
    path: &Path,
    session: &mut FactorySession,
    url: &str,
    private_key: &morph_key_input::SecretString,
) -> Result<Value> {
    session.verify_admission_binding()?;
    let live = session
        .journal
        .current()
        .ok_or_else(|| anyhow!("no observed Factory"))?;
    crate::value_limit::read_value_limit_policy(&session.policy)?.enforce(
        &ValueSubject::from_manifest(&live.manifest, live.state_carrier_capacity)?,
    )?;
    let participant = session.journal.local_participant();
    let public = session
        .journal
        .members()
        .iter()
        .find(|member| member.participant == participant)
        .ok_or_else(|| anyhow!("local Factory member missing"))?
        .pubkey_sec1
        .clone();
    let key = crate::multi_asset_signatures::channel_signing_key(private_key, &public)?;
    let endpoint = crate::multi_asset_session_chain::rpc_endpoint(url)?;
    let rpc = crate::rpc::CkbRpcClient::new(endpoint.as_str())?;
    let checkpoint = rpc.tip_header()?;
    crate::devnet::factory_operator::validate_live_custody(&rpc, live, &session.contracts_dir)?;
    crate::admission::observe_custody(&session.admission_config, &session.contracts_dir, live)?;
    let digest = session.journal.reserve_dispute_signature()?;
    session.save(path)?;
    crate::devnet::factory_operator::verify_checkpoint(&rpc, &checkpoint)?;
    let signature: Signature = key
        .sign_prehash(&digest)
        .map_err(|_| anyhow!("Factory dispute signing failed"))?;
    let signed = FactoryParticipantSignature {
        participant,
        pubkey_sec1: public,
        signature: signature.to_bytes().to_vec(),
    };
    let complete = session.journal.record_dispute_signature(signed.clone())?;
    session.save(path)?;
    Ok(json!({"receipt":FactoryDisputeReceipt::from_core(&digest,&signed), "complete":complete}))
}
