//! Independent Factory authority. Public packets are review data; only this
//! stable, locked journal can reserve a local participant's signing authority.
use std::path::{Path, PathBuf};

use anyhow::{Result, anyhow, ensure};
use ckb_types::{bytes::Bytes, packed, prelude::*};
use clap::Subcommand;
#[cfg(feature = "devnet")]
use k256::ecdsa::{Signature, signature::hazmat::PrehashSigner};
use morph_core::*;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::canonical_fields::hash;
use crate::factory_packets::{FactorySignatureReceipt, StoredFactoryRequest, read_request};
use crate::multi_asset_packages::{canonical_hex, read_bounded_json};
use crate::persistence::{lock_private_path, write_private_atomic, write_private_immutable};

const SCHEMA: &str = "morph.factory_signer_session.v3";
const MAX_JOURNAL_BYTES: usize = 16 * 1024 * 1024;
pub(super) mod dispute;
pub(super) mod succession;

#[derive(Debug, Subcommand)]
pub(crate) enum FactorySessionCommand {
    /// Exchange and sign fee-independent Factory allocation proposals.
    Dispute {
        #[command(subcommand)]
        command: dispute::DisputeSessionCommand,
    },
    /// Prepare durable recovery and authorize an exact voluntary departure.
    #[cfg(feature = "devnet")]
    Succession {
        #[command(subcommand)]
        command: succession::SuccessionSessionCommand,
    },
    /// Create one participant's authority at a stable path for exact root terms.
    Init {
        #[arg(long)]
        request: PathBuf,
        #[arg(long)]
        local_participant: String,
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        max_fee: u64,
        #[arg(long)]
        admission_config: PathBuf,
        #[arg(long, default_value = "target/riscv64imac-unknown-none-elf/release")]
        contracts_dir: PathBuf,
    },
    Inspect,
    /// Export current proof data for preparation, without copying signer authority.
    ExportContext {
        #[arg(long)]
        output: PathBuf,
    },
    Prepare {
        #[arg(long)]
        request: PathBuf,
    },
    /// Explicit alternative spend; the previous approval remains valid until spent.
    Replace {
        #[arg(long)]
        previous_request: String,
        #[arg(long)]
        request: PathBuf,
    },
    Cancel {
        #[arg(long)]
        request_id: String,
    },
    #[cfg(feature = "devnet")]
    Sign {
        #[arg(long)]
        rpc_url: String,
        #[arg(long)]
        request_id: String,
        #[arg(long = "private-key-file", env = "MORPH_CHANNEL_PRIVATE_KEY_FILE", hide_env_values = true, value_name = "PATH", value_parser = morph_key_input::secp256k1_file)]
        private_key: morph_key_input::SecretString,
    },
    AddSignature {
        #[arg(long)]
        request_id: String,
        #[arg(long)]
        signature: PathBuf,
    },
    /// Export a complete protocol authorization; wallet witnesses are separate.
    Export {
        #[arg(long)]
        request_id: String,
        #[arg(long)]
        store_dir: PathBuf,
    },
    #[cfg(feature = "devnet")]
    Confirm {
        #[arg(long)]
        rpc_url: String,
        #[arg(long)]
        request_id: String,
        /// Required for a retained successor; omit only for complete materialisation.
        #[arg(long)]
        state_out_point: Option<String>,
        #[arg(long)]
        min_confirmations: u64,
    },
    #[cfg(feature = "devnet")]
    Refresh {
        #[arg(long)]
        rpc_url: String,
        #[arg(long)]
        transaction_hash: String,
        #[arg(long)]
        state_out_point: String,
        #[arg(long)]
        min_confirmations: u64,
        /// Required only when a full-consent replacement changed the root data.
        #[arg(long)]
        full_request: Option<PathBuf>,
    },
    #[cfg(feature = "devnet")]
    Reconcile {
        #[arg(long)]
        rpc_url: String,
        #[arg(long)]
        context: PathBuf,
        #[arg(long)]
        min_confirmations: u64,
    },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FactorySession {
    schema: String,
    journal: FactorySignerJournal,
    contracts_dir: PathBuf,
    policy: PathBuf,
    max_fee: u64,
    admission_config: PathBuf,
    admission_config_hash: Bytes32,
    successions: Vec<succession::Reservation>,
    successor: Option<succession::Handoff>,
}
impl FactorySession {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.schema == SCHEMA,
            "unsupported Factory signer journal schema"
        );
        ensure!(
            self.contracts_dir.is_absolute()
                && self.policy.is_absolute()
                && self.admission_config.is_absolute(),
            "Factory authority configuration must use absolute paths"
        );
        ensure!(self.max_fee > 0, "Factory maximum fee must be positive");
        self.journal.validate()?;
        let mut sources = std::collections::BTreeSet::new();
        for departure in &self.successions {
            let point = departure.source()?;
            ensure!(
                sources.insert((point.tx_hash, point.index)),
                "duplicate Factory succession source"
            );
            departure.validate(&self.journal.local_participant())?;
        }
        if let Some(successor) = &self.successor {
            successor.validate(&self.journal)?;
        }
        Ok(())
    }
    fn save(&self, path: &Path) -> Result<()> {
        self.validate()?;
        let bytes = serde_json::to_vec_pretty(self)?;
        ensure!(
            bytes.len() <= MAX_JOURNAL_BYTES,
            "Factory journal exceeds its configured artifact bound"
        );
        write_private_atomic(path, &bytes)
    }
    fn verify_admission_binding(&self) -> Result<()> {
        ensure!(
            blake2b256(&std::fs::read(&self.admission_config)?) == self.admission_config_hash,
            "Factory admission configuration changed; retain the original shared pilot authority"
        );
        Ok(())
    }
    fn admit(&self, request: &FactorySigningRequest) -> Result<()> {
        self.verify_admission_binding()?;
        if let Some(source) = &request.source {
            for departure in &self.successions {
                ensure!(
                    departure.source()? != source.state_out_point,
                    "Factory source already reserved for an exact voluntary departure"
                );
            }
        }
        crate::value_limit::read_value_limit_policy(&self.policy)?
            .enforce(&ValueSubject::from_factory_request(request)?)?;
        crate::factory_artifacts::validate_request_artifacts(request, &self.contracts_dir)?;
        crate::admission::require_reserved(&self.admission_config, &self.contracts_dir, request)
    }
    fn inspect(&self) -> Result<Value> {
        self.validate()?;
        let active = self
            .journal
            .active_request_id()
            .map(|id| StoredFactoryRequest::from_core(self.journal.request(&id)?)?.inspect())
            .transpose()?;
        Ok(
            json!({"schema":"morph.factory_session_review.v1", "local_participant":canonical_hex(&self.journal.local_participant()),
            "current":self.journal.current().map(crate::factory_packets::StoredFactoryCustody::from_core).transpose()?,
            "active_request":active,"contracts_dir":self.contracts_dir,"policy":self.policy,
            "settlement_rule":"Only canonical source consumption settles Factory rights; replacement does not revoke earlier approvals."}),
        )
    }
}

/// The reservation and the completed local vote bracket the private-key call
/// with separate durable writes. A failed guard/signing call keeps the first
/// write; a failed second write cannot release a receipt.
#[cfg(any(feature = "devnet", test))]
fn sign_reserved(
    session: &mut FactorySession,
    path: &Path,
    id: &Bytes32,
    signer: impl FnOnce(&FactorySigningReservation) -> Result<FactoryParticipantSignature>,
) -> Result<FactorySignatureReceipt> {
    let request = session.journal.request(id)?.clone();
    let reservation = session.journal.reserve_signature(id)?;
    session.save(path)?;
    let signature = signer(&reservation)?;
    session.journal.record_signature(id, signature.clone())?;
    session.save(path)?;
    FactorySignatureReceipt::new(&request, &signature)
}

pub(crate) fn authorized_transaction(
    request: &FactorySigningRequest,
    authorization: Vec<u8>,
) -> Result<packed::Transaction> {
    let first = match request.role {
        FactorySigningRole::RootFunding | FactorySigningRole::MetadataUpdate => {
            packed::WitnessArgs::new_builder()
                .input_type(Some(Bytes::from(authorization)).pack())
                .build()
        }
        FactorySigningRole::Materialisation | FactorySigningRole::Transition => {
            packed::WitnessArgs::new_builder()
                .input_type(request.cooperative_input_type().map(Bytes::from).pack())
                .output_type(Some(Bytes::from(authorization)).pack())
                .build()
        }
    };
    let raw = request.raw_transaction()?;
    let mut witnesses = vec![Bytes::new(); raw.inputs().len()];
    ensure!(!witnesses.is_empty(), "Factory request has no input");
    witnesses[0] = first.as_bytes();
    let tx = packed::Transaction::new_builder()
        .raw(raw)
        .witnesses(witnesses.pack())
        .build();
    request.verify_authorized_transaction(&tx)?;
    Ok(tx)
}

pub(crate) fn run(path: &Path, command: FactorySessionCommand) -> Result<Value> {
    let _lock = lock_private_path(path)?;
    if let FactorySessionCommand::Init {
        request,
        local_participant,
        policy,
        max_fee,
        admission_config,
        contracts_dir,
    } = command
    {
        ensure!(!path.exists(), "Factory authority path already exists");
        let request = read_request(&request)?.decode()?;
        let journal = FactorySignerJournal::new_root(
            request.clone(),
            request.members()?,
            hash(&local_participant)?,
        )?;
        let admission_config = std::fs::canonicalize(admission_config)?;
        let admission_config_hash = blake2b256(&std::fs::read(&admission_config)?);
        let session = FactorySession {
            schema: SCHEMA.to_string(),
            journal,
            contracts_dir: std::fs::canonicalize(contracts_dir)?,
            policy: std::fs::canonicalize(policy)?,
            max_fee,
            admission_config,
            admission_config_hash,
            successions: vec![],
            successor: None,
        };
        session.admit(&request)?;
        session.save(path)?;
        return session.inspect();
    }
    let mut session: FactorySession = read_bounded_json(path, MAX_JOURNAL_BYTES)?;
    session.validate()?;
    match command {
        FactorySessionCommand::Init { .. } => unreachable_command(),
        FactorySessionCommand::Dispute { command } => dispute::run(path, &mut session, command),
        #[cfg(feature = "devnet")]
        FactorySessionCommand::Succession { command } => {
            succession::run(path, &mut session, command)
        }
        FactorySessionCommand::Inspect => session.inspect(),
        FactorySessionCommand::ExportContext { output } => {
            let context =
                crate::factory_context::FactoryPreparationContext::from_journal(&session.journal)?;
            write_private_immutable(&output, &serde_json::to_vec_pretty(&context)?)?;
            Ok(
                json!({"schema":"morph.factory_context_export.v1","context":output,"signer_authority":false}),
            )
        }
        FactorySessionCommand::Prepare { request } => {
            let request = read_request(&request)?.decode()?;
            session.admit(&request)?;
            let id = session.journal.prepare_request(request)?;
            session.save(path)?;
            Ok(json!({"request_id":canonical_hex(&id),"prepared":true}))
        }
        FactorySessionCommand::Replace {
            previous_request,
            request,
        } => {
            let request = read_request(&request)?.decode()?;
            session.admit(&request)?;
            let id = session
                .journal
                .prepare_replacement(&hash(&previous_request)?, request)?;
            session.save(path)?;
            Ok(json!({"request_id":canonical_hex(&id),"previous_approval_remains_valid":true}))
        }
        FactorySessionCommand::Cancel { request_id } => {
            session.journal.cancel_request(&hash(&request_id)?)?;
            session.save(path)?;
            session.inspect()
        }
        #[cfg(feature = "devnet")]
        FactorySessionCommand::Sign {
            rpc_url,
            request_id,
            private_key,
        } => {
            let id = hash(&request_id)?;
            let request = session.journal.request(&id)?.clone();
            session.admit(&request)?;
            let member = session
                .journal
                .members()
                .iter()
                .find(|member| member.participant == session.journal.local_participant())
                .ok_or_else(|| anyhow!("local Factory member missing"))?;
            // Key matching precedes reservation; no signature can escape without
            // durable reservation and a complete live-chain authorization check.
            let key = crate::multi_asset_signatures::channel_signing_key(
                &private_key,
                &member.pubkey_sec1,
            )?;
            let public = member.pubkey_sec1.clone();
            let endpoint = crate::multi_asset_session_chain::rpc_endpoint(&rpc_url)?;
            let rpc = crate::rpc::CkbRpcClient::new(endpoint.as_str())?;
            let guard = crate::devnet::factory_operator::verify_request(
                &rpc,
                &request,
                &session.contracts_dir,
                session.max_fee,
            )?;
            crate::admission::reserve_native(
                &rpc,
                &session.admission_config,
                &session.contracts_dir,
                &request,
                false,
                session.max_fee,
            )?;
            let participant = session.journal.local_participant();
            let receipt = sign_reserved(&mut session, path, &id, |reservation| {
                crate::devnet::factory_operator::verify_checkpoint(&rpc, &guard)?;
                let signature: Signature = key
                    .sign_prehash(&reservation.signing_digest)
                    .map_err(|_| anyhow!("Factory signing failed"))?;
                Ok(FactoryParticipantSignature {
                    participant,
                    pubkey_sec1: public,
                    signature: signature.to_bytes().to_vec(),
                })
            })?;
            Ok(serde_json::to_value(receipt)?)
        }
        FactorySessionCommand::AddSignature {
            request_id,
            signature,
        } => {
            let id = hash(&request_id)?;
            let receipt: FactorySignatureReceipt = read_bounded_json(&signature, 4096)?;
            let signature = receipt.verify(session.journal.request(&id)?)?;
            session.journal.record_signature(&id, signature)?;
            session.save(path)?;
            session.inspect()
        }
        FactorySessionCommand::Export {
            request_id,
            store_dir,
        } => {
            let id = hash(&request_id)?;
            let request = session.journal.request(&id)?;
            let tx = authorized_transaction(request, session.journal.authorized_witness(&id)?)?;
            let packet = StoredFactoryRequest::from_core(request)?;
            let directory = store_dir.join(hex::encode(id));
            let packet_path = directory.join("request.json");
            let tx_path = directory.join("protocol-authorized.tx");
            write_private_immutable(&packet_path, &serde_json::to_vec_pretty(&packet)?)?;
            write_private_immutable(&tx_path, tx.as_slice())?;
            Ok(
                json!({"schema":"morph.factory_authorization_export.v1","request":packet_path,"transaction":tx_path,
                "request_id":canonical_hex(&id),"transaction_hash":canonical_hex(tx.calc_tx_hash().as_slice()),"broadcast":false}),
            )
        }
        #[cfg(feature = "devnet")]
        FactorySessionCommand::Confirm {
            rpc_url,
            request_id,
            state_out_point,
            min_confirmations,
        } => {
            session.verify_admission_binding()?;
            let id = hash(&request_id)?;
            let request = session.journal.request(&id)?.clone();
            let endpoint = crate::multi_asset_session_chain::rpc_endpoint(&rpc_url)?;
            let rpc = crate::rpc::CkbRpcClient::new(endpoint.as_str())?;
            let (observed, signatures) = crate::devnet::factory_operator::confirm_request(
                &rpc,
                &request,
                state_out_point.as_deref(),
                min_confirmations,
                &session.contracts_dir,
            )?;
            crate::admission::observe(
                &session.admission_config,
                &session.contracts_dir,
                &request,
                observed.as_ref(),
            )?;
            for signature in signatures {
                session.journal.record_signature(&id, signature)?;
            }
            session.journal.confirm_request(&id, observed)?;
            session.save(path)?;
            session.inspect()
        }
        #[cfg(feature = "devnet")]
        FactorySessionCommand::Refresh {
            rpc_url,
            transaction_hash,
            state_out_point,
            min_confirmations,
            full_request,
        } => {
            session.verify_admission_binding()?;
            let request = full_request
                .as_deref()
                .map(read_request)
                .transpose()?
                .map(|value| value.decode())
                .transpose()?;
            let endpoint = crate::multi_asset_session_chain::rpc_endpoint(&rpc_url)?;
            let rpc = crate::rpc::CkbRpcClient::new(endpoint.as_str())?;
            let (custody, rights) = crate::devnet::factory_operator::refresh_custody(
                &rpc,
                crate::devnet::factory_operator::RefreshOptions {
                    source: session
                        .journal
                        .current()
                        .ok_or_else(|| anyhow!("Factory has no current custody"))?,
                    rights: session
                        .journal
                        .current_rights()
                        .ok_or_else(|| anyhow!("Factory proof data missing"))?,
                    transaction_hash: &transaction_hash,
                    state_out_point: &state_out_point,
                    min_confirmations,
                    contracts_dir: &session.contracts_dir,
                    full_request: request.as_ref(),
                },
            )?;
            crate::admission::observe_custody(
                &session.admission_config,
                &session.contracts_dir,
                &custody,
            )?;
            session.journal.observe_canonical(custody, rights)?;
            session.save(path)?;
            session.inspect()
        }
        #[cfg(feature = "devnet")]
        FactorySessionCommand::Reconcile {
            rpc_url,
            context,
            min_confirmations,
        } => {
            session.verify_admission_binding()?;
            let context: crate::factory_context::FactoryPreparationContext =
                read_bounded_json(&context, 4 * 1024 * 1024)?;
            let (custody, members, rights) = context.decode()?;
            ensure!(
                members == session.journal.members(),
                "canonical context has another Factory membership"
            );
            let endpoint = crate::multi_asset_session_chain::rpc_endpoint(&rpc_url)?;
            let rpc = crate::rpc::CkbRpcClient::new(endpoint.as_str())?;
            let checkpoint = rpc.tip_header()?;
            crate::devnet::multi_asset_splice_operator::canonical_transaction(
                &rpc,
                custody.state_out_point.tx_hash.into(),
                min_confirmations,
            )?;
            crate::devnet::factory_operator::validate_live_custody(
                &rpc,
                &custody,
                &session.contracts_dir,
            )?;
            crate::devnet::factory_operator::verify_checkpoint(&rpc, &checkpoint)?;
            // This changes observed chain facts and keeps all earlier votes,
            // reservations and alternative approvals in the same journal.
            crate::admission::observe_custody(
                &session.admission_config,
                &session.contracts_dir,
                &custody,
            )?;
            session.journal.observe_canonical(custody, rights)?;
            session.save(path)?;
            session.inspect()
        }
    }
}

fn unreachable_command() -> Result<Value> {
    Err(anyhow!("initial Factory command was already handled"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use k256::ecdsa::{Signature, SigningKey, signature::hazmat::PrehashSigner};

    struct Directory(PathBuf);
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn fixture(count: u8) -> (Directory, FactorySigningRequest) {
        let directory = Directory(std::env::temp_dir().join(format!(
            "morph-factory-journals-{count}-{}-{}", std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        )));
        let contracts = directory.0.join("contracts");
        std::fs::create_dir_all(&contracts).unwrap();
        for name in [
            "morph-factory-type",
            "morph-state-lock",
            "morph-factory-vault-lock",
        ] {
            std::fs::write(contracts.join(name), name.as_bytes()).unwrap();
        }
        let (mut terms, _, cells) = crate::factory_root_transaction::tests::fixture();
        terms.members = (1..=count)
            .map(|seed| crate::factory_packets::FactoryMemberTerms {
                participant: canonical_hex(&[seed; 32]),
                pubkey: canonical_hex(
                    SigningKey::from_slice(&[seed; 32])
                        .unwrap()
                        .verifying_key()
                        .to_sec1_point(true)
                        .as_bytes(),
                ),
            })
            .collect();
        terms.rights = terms
            .members
            .iter()
            .map(|member| crate::factory_packets::FactoryRightTerms {
                participant: member.participant.clone(),
                subchannel: canonical_hex(&[19; 32]),
                kind: FactoryRightKind::ReserveClaim,
                asset_type: None,
                quantity: "1000000000".to_string(),
            })
            .collect();
        let prepared = terms
            .build(
                [41; 32],
                crate::factory_root_transaction::FactoryAuthorityHashes {
                    factory_type: blake2b256(b"morph-factory-type"),
                    state_lock: blake2b256(b"morph-state-lock"),
                    vault_lock: blake2b256(b"morph-factory-vault-lock"),
                },
                &cells,
                100_000_000,
            )
            .unwrap();
        let request = prepared.signing_request().unwrap();
        let request_path = directory.0.join("public-request.json");
        std::fs::write(
            &request_path,
            serde_json::to_vec(&StoredFactoryRequest::from_core(&request).unwrap()).unwrap(),
        )
        .unwrap();
        let policy = directory.0.join("policy.json");
        std::fs::write(
            &policy,
            serde_json::to_vec(&ValueLimitPolicy {
                schema: VALUE_LIMIT_POLICY_SCHEMA.to_string(),
                created_unix_ms: 0,
                max_channel_ckb_capacity: 200_000_000_000,
                max_xudt_amounts: Default::default(),
            })
            .unwrap(),
        )
        .unwrap();
        for seed in 1..=count {
            let session = FactorySession {
                schema: SCHEMA.to_string(),
                journal: FactorySignerJournal::new_root(
                    request.clone(),
                    request.members().unwrap(),
                    [seed; 32],
                )
                .unwrap(),
                contracts_dir: contracts.clone(),
                policy: policy.clone(),
                max_fee: 100_000_000,
                admission_config: directory.0.join("unused-core-test-admission.json"),
                admission_config_hash: [1; 32],
                successions: vec![],
                successor: None,
            };
            session
                .save(&directory.0.join("authority").join(format!("{seed}.json")))
                .unwrap();
        }
        (directory, request)
    }
    fn sign(seed: u8, reservation: &FactorySigningReservation) -> FactoryParticipantSignature {
        let key = SigningKey::from_slice(&[seed; 32]).unwrap();
        let signature: Signature = key.sign_prehash(&reservation.signing_digest).unwrap();
        FactoryParticipantSignature {
            participant: [seed; 32],
            pubkey_sec1: key.verifying_key().to_sec1_point(true).as_bytes().to_vec(),
            signature: signature.to_bytes().to_vec(),
        }
    }

    #[test]
    fn independent_factory_journals_require_all_members_for_two_three_and_sixteen() {
        for count in [2, 3, 16] {
            let (directory, request) = fixture(count);
            let id = request.request_id().unwrap();
            let mut receipts = vec![];
            for seed in 1..=count {
                let path = directory.0.join("authority").join(format!("{seed}.json"));
                let _lock = lock_private_path(&path).unwrap();
                assert!(
                    crate::persistence::try_lock_private_path(&path)
                        .unwrap()
                        .is_none()
                );
                let mut session: FactorySession =
                    read_bounded_json(&path, MAX_JOURNAL_BYTES).unwrap();
                let initial = std::fs::read(&path).unwrap();
                let unreserved = sign(
                    seed,
                    &FactorySigningReservation {
                        request_id: id,
                        sequence: 1,
                        role: request.role,
                        signing_digest: request.signing_digest().unwrap(),
                        source_state: None,
                        target_update_number: Some(0),
                    },
                );
                assert_eq!(
                    session.journal.record_signature(&id, unreserved),
                    Err(FactoryBackendError::UnreservedSignature)
                );
                assert_eq!(std::fs::read(&path).unwrap(), initial);
                let receipt = sign_reserved(&mut session, &path, &id, |reservation| {
                    let mut saved: FactorySession = read_bounded_json(&path, MAX_JOURNAL_BYTES)?;
                    assert_eq!(saved.journal.local_participant(), [seed; 32]);
                    assert!(saved.journal.signatures(&id)?.is_empty());
                    assert_eq!(
                        saved.journal.cancel_request(&id),
                        Err(FactoryBackendError::ConflictingVote)
                    );
                    Ok(sign(seed, reservation))
                })
                .unwrap();
                let restored: FactorySession = read_bounded_json(&path, MAX_JOURNAL_BYTES).unwrap();
                assert_eq!(restored.journal.signatures(&id).unwrap().len(), 1);
                assert_eq!(
                    restored.journal.authorized_witness(&id),
                    Err(FactoryBackendError::IncompleteSignatures)
                );
                let mut unreserved = serde_json::to_value(&restored).unwrap();
                unreserved["journal"]["requests"][0]["reservation_sequence"] = json!(null);
                assert!(serde_json::from_value::<FactorySession>(unreserved).is_err());
                let receipt_path = directory.0.join(format!("receipt-{seed}.json"));
                std::fs::write(&receipt_path, serde_json::to_vec(&receipt).unwrap()).unwrap();
                receipts.push(receipt_path);
            }
            let first = directory.0.join("authority/1.json");
            let store = directory.0.join("authorized");
            for receipt in &receipts[1..receipts.len() - 1] {
                run(
                    &first,
                    FactorySessionCommand::AddSignature {
                        request_id: canonical_hex(&id),
                        signature: receipt.clone(),
                    },
                )
                .unwrap();
            }
            assert!(
                run(
                    &first,
                    FactorySessionCommand::Export {
                        request_id: canonical_hex(&id),
                        store_dir: store.clone(),
                    }
                )
                .is_err()
            );
            assert!(!store.exists());
            run(
                &first,
                FactorySessionCommand::AddSignature {
                    request_id: canonical_hex(&id),
                    signature: receipts.last().unwrap().clone(),
                },
            )
            .unwrap();
            let exported = run(
                &first,
                FactorySessionCommand::Export {
                    request_id: canonical_hex(&id),
                    store_dir: store.clone(),
                },
            )
            .unwrap();
            let tx = std::fs::read(exported["transaction"].as_str().unwrap()).unwrap();
            request
                .verify_authorized_transaction(&packed::Transaction::from_slice(&tx).unwrap())
                .unwrap();
            for seed in 2..=count {
                let path = directory.0.join("authority").join(format!("{seed}.json"));
                let session: FactorySession = read_bounded_json(&path, MAX_JOURNAL_BYTES).unwrap();
                assert_eq!(session.journal.signatures(&id).unwrap().len(), 1);
                assert_eq!(session.journal.local_participant(), [seed; 32]);
            }
        }
    }

    #[test]
    fn factory_signer_process_crash_fixture() {
        let Some(stage) = std::env::var_os("MORPH_TEST_FACTORY_CRASH_STAGE") else {
            return;
        };
        let path = PathBuf::from(std::env::var_os("MORPH_TEST_FACTORY_CRASH_PATH").unwrap());
        let _lock = lock_private_path(&path).unwrap();
        let mut session: FactorySession = read_bounded_json(&path, MAX_JOURNAL_BYTES).unwrap();
        let id = session.journal.active_request_id().unwrap();
        sign_reserved(&mut session, &path, &id, |reservation| {
            if stage == "reserved" {
                std::process::exit(73);
            }
            Ok(sign(1, reservation))
        })
        .unwrap();
        std::process::exit(74);
    }

    #[test]
    fn factory_process_exit_preserves_reservation_and_lost_signature_receipt_is_recoverable() {
        let (directory, request) = fixture(2);
        let path = directory.0.join("authority/1.json");
        let id = request.request_id().unwrap();
        for (stage, code, signatures) in [("reserved", 73, 0), ("recorded", 74, 1)] {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "factory_session::tests::factory_signer_process_crash_fixture",
                    "--nocapture",
                ])
                .env("MORPH_TEST_FACTORY_CRASH_STAGE", stage)
                .env("MORPH_TEST_FACTORY_CRASH_PATH", &path)
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(code));
            let mut saved: FactorySession = read_bounded_json(&path, MAX_JOURNAL_BYTES).unwrap();
            assert_eq!(saved.journal.signatures(&id).unwrap().len(), signatures);
            assert_eq!(saved.journal.reserve_signature(&id).unwrap().sequence, 1);
            assert_eq!(
                saved.journal.cancel_request(&id),
                Err(FactoryBackendError::ConflictingVote)
            );
            assert!(
                crate::persistence::try_lock_private_path(&path)
                    .unwrap()
                    .is_some()
            );
        }
        let _lock = lock_private_path(&path).unwrap();
        let mut session: FactorySession = read_bounded_json(&path, MAX_JOURNAL_BYTES).unwrap();
        let original = std::fs::read(&path).unwrap();
        let receipt = sign_reserved(&mut session, &path, &id, |reservation| {
            Ok(sign(1, reservation))
        })
        .unwrap();
        receipt.verify(&request).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), original);
    }

    #[test]
    fn failed_checkpoint_or_record_persistence_never_releases_a_factory_receipt() {
        let (directory, request) = fixture(2);
        let path = directory.0.join("authority/1.json");
        let id = request.request_id().unwrap();
        let _lock = lock_private_path(&path).unwrap();
        let mut session: FactorySession = read_bounded_json(&path, MAX_JOURNAL_BYTES).unwrap();
        assert!(
            sign_reserved(&mut session, &path, &id, |_| Err(anyhow!(
                "injected guard failure"
            )))
            .is_err()
        );
        let saved: FactorySession = read_bounded_json(&path, MAX_JOURNAL_BYTES).unwrap();
        assert!(saved.journal.signatures(&id).unwrap().is_empty());
        let parent = path.parent().unwrap();
        let parked = directory.0.join("parked-authority");
        let result = sign_reserved(&mut session, &path, &id, |reservation| {
            std::fs::rename(parent, &parked)?;
            std::fs::write(parent, b"injected non-directory during record persistence")?;
            Ok(sign(1, reservation))
        });
        assert!(result.is_err());
        std::fs::remove_file(parent).unwrap();
        std::fs::rename(&parked, parent).unwrap();
        let mut restored: FactorySession = read_bounded_json(&path, MAX_JOURNAL_BYTES).unwrap();
        assert!(restored.journal.signatures(&id).unwrap().is_empty());
        assert_eq!(
            restored.journal.cancel_request(&id),
            Err(FactoryBackendError::ConflictingVote)
        );
        let receipt = sign_reserved(&mut restored, &path, &id, |reservation| {
            Ok(sign(1, reservation))
        })
        .unwrap();
        receipt.verify(&request).unwrap();
        assert_eq!(
            read_bounded_json::<FactorySession>(&path, MAX_JOURNAL_BYTES)
                .unwrap()
                .journal
                .signatures(&id)
                .unwrap()
                .len(),
            1
        );
    }
}
