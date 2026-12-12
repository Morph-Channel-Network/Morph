use super::*;
use crate::factory_packets::{
    FactoryDisputeReceipt, FactoryRightTerms, StoredFactoryDisputeCertificate,
    StoredFactoryDisputeProposal,
};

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
            ensure!(
                digest == session.journal.pending_dispute_digest()?,
                "dispute receipt is for another allocation"
            );
            let complete = session.journal.record_dispute_signature(signature)?;
            session.save(path)?;
            Ok(json!({"complete":complete}))
        }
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
