//! Keep an exact departure reservation in the old participant authority.
use super::*;
use crate::factory_packets::FactoryDisputeReceipt;
#[cfg(feature = "devnet")]
use anyhow::Context;
#[cfg(feature = "devnet")]
use morph_core::FactorySuccessionPlan;
#[cfg(feature = "devnet")]
use morph_packages::factory_succession::succession_receipts;
use morph_packages::factory_succession::{FactorySuccessionBundle, FactorySuccessionDraft};
use morph_script_common::factory_multi_asset::FactorySuccessionRole;

#[derive(Debug, Subcommand)]
#[cfg(feature = "devnet")]
pub(crate) enum SuccessionSessionCommand {
    /// Save complete successor recovery before authorizing the new roster.
    Recover {
        #[arg(long)]
        draft: PathBuf,
        #[arg(long)]
        rpc_url: String,
        #[arg(long = "private-key-file", env = "MORPH_CHANNEL_PRIVATE_KEY_FILE", hide_env_values = true, value_name = "PATH", value_parser = morph_key_input::secp256k1_file)]
        private_key: morph_key_input::SecretString,
    },
    /// Authorize retirement only after all survivor recovery receipts exist.
    Retire {
        #[arg(long)]
        draft: PathBuf,
        #[arg(long)]
        rpc_url: String,
        #[arg(long)]
        recovery: PathBuf,
        #[arg(long = "private-key-file", env = "MORPH_CHANNEL_PRIVATE_KEY_FILE", hide_env_values = true, value_name = "PATH", value_parser = morph_key_input::secp256k1_file)]
        private_key: morph_key_input::SecretString,
    },
    /// Recover a saved receipt from this signer after a lost response.
    ExportReceipt {
        #[arg(long)]
        digest: String,
        #[arg(long)]
        output: PathBuf,
    },
    /// Install the confirmed successor in this existing survivor authority.
    Adopt {
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long)]
        activation_transaction: String,
        #[arg(long)]
        rpc_url: String,
        #[arg(long, default_value_t = 1)]
        min_confirmations: u64,
    },
    /// Restore the exact predecessor authority when its bridge is orphaned.
    RestorePredecessor {
        #[arg(long)]
        rpc_url: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Reservation {
    draft: FactorySuccessionDraft,
    retirement_reserved: bool,
    #[serde(deserialize_with = "morph_packages::persistence::required_option")]
    recovery_receipt: Option<FactoryDisputeReceipt>,
    #[serde(deserialize_with = "morph_packages::persistence::required_option")]
    retirement_receipt: Option<FactoryDisputeReceipt>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Handoff {
    bundle: FactorySuccessionBundle,
    activation: MultiAssetOutPoint,
    alternate: FactorySignerJournal,
    successor_active: bool,
}

impl Handoff {
    pub(super) fn validate(&self, active: &FactorySignerJournal) -> Result<()> {
        let plan = self.bundle.draft.plan()?;
        let (source, members, _) = self.bundle.draft.source.decode()?;
        let successor = plan.activated_custody(self.activation.clone())?;
        let (old_journal, new_journal) = if self.successor_active {
            (&self.alternate, active)
        } else {
            (active, &self.alternate)
        };
        ensure!(
            old_journal.local_participant() == new_journal.local_participant()
                && old_journal.authority_identity().identity_matches(&source)?
                && old_journal.members() == members
                && new_journal
                    .authority_identity()
                    .identity_matches(&successor)?
                && new_journal.members() == plan.survivors(),
            "Factory handoff journal authorities differ from the exact bridge"
        );
        Ok(())
    }
}

impl Reservation {
    pub(super) fn source(&self) -> Result<MultiAssetOutPoint> {
        self.draft.source.custody.state_out_point.decode()
    }

    pub(super) fn validate(&self, local: &Bytes32) -> Result<()> {
        let plan = self.draft.plan()?;
        let (_, members, _) = self.draft.source.decode()?;
        let authorized = [
            (
                FactorySuccessionRole::Recovery,
                plan.survivors(),
                self.recovery_receipt.as_ref(),
            ),
            (
                FactorySuccessionRole::Retirement,
                members.as_slice(),
                self.retirement_receipt.as_ref(),
            ),
        ];
        ensure!(
            self.retirement_receipt.is_none() || self.retirement_reserved,
            "Factory departure receipt precedes reservation"
        );
        for (role, roster, receipt) in authorized {
            if let Some(receipt) = receipt {
                let (digest, signature) = receipt.decode()?;
                ensure!(
                    digest == plan.digest(role)
                        && &signature.participant == local
                        && roster.iter().any(|member| {
                            member.participant == signature.participant
                                && member.pubkey_sec1 == signature.pubkey_sec1
                        }),
                    "Factory succession receipt differs from its reserved authority"
                );
                use k256::ecdsa::signature::hazmat::PrehashVerifier;
                let key = k256::ecdsa::VerifyingKey::from_sec1_bytes(&signature.pubkey_sec1)
                    .map_err(|_| anyhow!("invalid Factory succession key"))?;
                let signature = k256::ecdsa::Signature::from_slice(&signature.signature)
                    .map_err(|_| anyhow!("invalid Factory succession receipt"))?;
                key.verify_prehash(&digest, &signature)
                    .map_err(|_| anyhow!("invalid Factory succession signature"))?;
            }
        }
        Ok(())
    }
}

#[cfg(feature = "devnet")]
fn authorize_retirement(
    reservation: &Reservation,
    plan: &FactorySuccessionPlan,
    file: &Path,
    local: &Bytes32,
) -> Result<()> {
    let receipts: Vec<FactoryDisputeReceipt> = read_bounded_json(file, 65_536)?;
    let signatures = succession_receipts(plan, FactorySuccessionRole::Recovery, &receipts)?;
    plan.verify_recovery(&signatures)?;
    if plan
        .survivors()
        .iter()
        .any(|member| &member.participant == local)
    {
        let own = reservation
            .recovery_receipt
            .as_ref()
            .context("survivor must retain its own proposed recovery before retirement")?;
        ensure!(
            receipts.contains(own),
            "supplied recovery omitted the locally saved receipt"
        );
    }
    Ok(())
}

#[cfg(feature = "devnet")]
pub(super) fn run(
    path: &Path,
    session: &mut FactorySession,
    command: SuccessionSessionCommand,
) -> Result<Value> {
    let (draft, url, recovery, key_input) = match command {
        SuccessionSessionCommand::Recover {
            draft,
            rpc_url,
            private_key,
        } => (draft, rpc_url, None, private_key),
        SuccessionSessionCommand::Retire {
            draft,
            rpc_url,
            recovery,
            private_key,
        } => (draft, rpc_url, Some(recovery), private_key),
        SuccessionSessionCommand::ExportReceipt { digest, output } => {
            let receipt = session
                .successions
                .iter()
                .flat_map(|entry| [&entry.recovery_receipt, &entry.retirement_receipt])
                .filter_map(Option::as_ref)
                .find(|receipt| receipt.signing_digest == digest)
                .context("no saved Factory succession receipt for this digest")?;
            write_private_immutable(&output, &serde_json::to_vec_pretty(receipt)?)?;
            return Ok(json!({"receipt":output}));
        }
        SuccessionSessionCommand::Adopt {
            bundle,
            activation_transaction,
            rpc_url,
            min_confirmations,
        } => {
            return adopt(
                path,
                session,
                &bundle,
                &activation_transaction,
                &rpc_url,
                min_confirmations,
            );
        }
        SuccessionSessionCommand::RestorePredecessor { rpc_url } => {
            return restore_predecessor(path, session, &rpc_url);
        }
    };
    session.verify_admission_binding()?;
    let draft: FactorySuccessionDraft = read_bounded_json(&draft, MAX_JOURNAL_BYTES)?;
    let plan = draft.plan()?;
    let (source, members, rights) = draft.source.decode()?;
    ensure!(
        Some(&source) == session.journal.current()
            && Some(rights.as_slice()) == session.journal.current_rights()
            && members == session.journal.members(),
        "Factory succession differs from independently recorded current authority"
    );
    let local = session.journal.local_participant();
    let member = members
        .iter()
        .find(|member| member.participant == local)
        .context("local member missing from retirement roster")?;
    let signer =
        crate::multi_asset_signatures::channel_signing_key(&key_input, &member.pubkey_sec1)?;
    let endpoint = crate::multi_asset_session_chain::rpc_endpoint(&url)?;
    let rpc = crate::rpc::CkbRpcClient::new(endpoint.as_str())?;
    crate::admission::require_succession_profile(
        &rpc,
        &session.admission_config,
        &session.contracts_dir,
    )?;
    let checkpoint = rpc.tip_header()?;
    crate::devnet::factory_operator::succession::verify_live_draft(
        &rpc,
        &draft,
        &plan,
        &session.contracts_dir,
        session.max_fee,
    )?;
    crate::admission::observe_custody(&session.admission_config, &session.contracts_dir, &source)?;
    crate::value_limit::read_value_limit_policy(&session.policy)?.enforce(
        &ValueSubject::from_manifest(&source.manifest, source.state_carrier_capacity)?,
    )?;
    let reservations = session
        .journal
        .source_authorizations(&source.state_out_point)?;
    ensure!(
        reservations.is_empty(),
        "an authorised Factory spend already uses the departure source"
    );
    let mut index = session.successions.len();
    for (candidate, saved) in session.successions.iter().enumerate() {
        if saved.source()? == source.state_out_point {
            ensure!(
                saved
                    .draft
                    .plan()?
                    .digest(FactorySuccessionRole::Retirement)
                    == plan.digest(FactorySuccessionRole::Retirement),
                "another departure already holds this Factory source"
            );
            index = candidate;
        }
    }
    let mut reservation = session
        .successions
        .get(index)
        .cloned()
        .unwrap_or(Reservation {
            draft,
            retirement_reserved: false,
            recovery_receipt: None,
            retirement_receipt: None,
        });
    let role = if let Some(file) = recovery {
        authorize_retirement(&reservation, &plan, &file, &local)?;
        reservation.retirement_reserved = true;
        FactorySuccessionRole::Retirement
    } else {
        ensure!(
            plan.survivors()
                .iter()
                .any(|member| member.participant == local),
            "only the continuing roster authorizes successor recovery"
        );
        FactorySuccessionRole::Recovery
    };
    if index == session.successions.len() {
        session.successions.push(reservation);
    } else {
        session.successions[index] = reservation;
    }
    // The exact body, rights data and permissionless activation are now
    // reconstructible from this fsynced reservation even if the caller dies.
    session.save(path)?;
    crate::devnet::factory_operator::verify_checkpoint(&rpc, &checkpoint)?;
    let digest = plan.digest(role);
    let receipt = match role {
        FactorySuccessionRole::Recovery => &mut session.successions[index].recovery_receipt,
        FactorySuccessionRole::Retirement => &mut session.successions[index].retirement_receipt,
    };
    if receipt.is_none() {
        let signature: Signature = signer
            .sign_prehash(&digest)
            .map_err(|_| anyhow!("Factory succession signing failed"))?;
        *receipt = Some(FactoryDisputeReceipt::from_core(
            &digest,
            &FactoryParticipantSignature {
                participant: local,
                pubkey_sec1: member.pubkey_sec1.clone(),
                signature: signature.to_bytes().to_vec(),
            },
        ));
    }
    let result = json!({"receipt":receipt,"transaction_hash":canonical_hex(plan.transaction().hash().as_slice())});
    session.save(path)?;
    Ok(result)
}

#[cfg(feature = "devnet")]
fn adopt(
    path: &Path,
    session: &mut FactorySession,
    bundle: &Path,
    activation_transaction: &str,
    rpc_url: &str,
    depth: u64,
) -> Result<Value> {
    session.verify_admission_binding()?;
    let bundle: FactorySuccessionBundle = read_bounded_json(bundle, MAX_JOURNAL_BYTES)?;
    let (source, _, _) = bundle.draft.source.decode()?;
    let endpoint = crate::multi_asset_session_chain::rpc_endpoint(rpc_url)?;
    let rpc = crate::rpc::CkbRpcClient::new(endpoint.as_str())?;
    let checkpoint = rpc.tip_header()?;
    let activation = MultiAssetOutPoint {
        tx_hash: hash(activation_transaction)?,
        index: 0,
    };
    let (plan, successor) = crate::devnet::factory_operator::succession::confirm_activation(
        &rpc,
        &bundle,
        &activation,
        &session.contracts_dir,
        depth,
    )?;
    let local = session.journal.local_participant();
    let reserved = session
        .successions
        .iter()
        .find(|reservation| {
            reservation
                .source()
                .is_ok_and(|point| point == source.state_out_point)
        })
        .context("local Factory participant lacks the durably reserved succession")?;
    let recovery = reserved
        .recovery_receipt
        .as_ref()
        .context("local survivor lacks a saved recovery receipt")?;
    ensure!(
        bundle.recovery.contains(recovery)
            && reserved
                .retirement_receipt
                .as_ref()
                .is_some_and(|receipt| bundle.retirement.contains(receipt)),
        "confirmed successor did not use this journal's two independent authorizations"
    );
    let rights = plan.survivor_rights().to_vec();
    let bridge = plan.transaction().hash().unpack();
    crate::devnet::factory_operator::verify_checkpoint(&rpc, &checkpoint)?;
    crate::admission::observe_succession(
        &rpc,
        &session.admission_config,
        &session.contracts_dir,
        &source,
        &successor,
        bridge,
    )?;
    crate::devnet::factory_operator::verify_checkpoint(&rpc, &checkpoint)?;
    if let Some(handoff) = &mut session.successor {
        let saved = handoff.bundle.draft.plan()?;
        ensure!(
            saved.transaction().hash() == plan.transaction().hash(),
            "another bridge owns this successor journal"
        );
        if !handoff.successor_active {
            std::mem::swap(&mut session.journal, &mut handoff.alternate);
            handoff.successor_active = true;
        }
        session.journal.observe_canonical(successor, rights)?;
        handoff.activation = activation;
    } else {
        ensure!(
            session.journal.current() == Some(&source),
            "retirement source differs from this local journal"
        );
        let next = FactorySignerJournal::from_confirmed(
            successor,
            rights,
            plan.survivors().to_vec(),
            local,
        )?;
        session.successor = Some(Handoff {
            bundle,
            activation,
            alternate: std::mem::replace(&mut session.journal, next),
            successor_active: true,
        });
    }
    session.save(path)?;
    session.inspect()
}

#[cfg(feature = "devnet")]
fn restore_predecessor(path: &Path, session: &mut FactorySession, rpc_url: &str) -> Result<Value> {
    session.verify_admission_binding()?;
    let handoff = session
        .successor
        .as_mut()
        .context("Factory journal has no recorded handoff")?;
    let endpoint = crate::multi_asset_session_chain::rpc_endpoint(rpc_url)?;
    let rpc = crate::rpc::CkbRpcClient::new(endpoint.as_str())?;
    let checkpoint = rpc.tip_header()?;
    let bridge = handoff.bundle.draft.plan()?.transaction().hash();
    ensure!(
        rpc.transaction(bridge.into())?.tx_status.status != ckb_jsonrpc_types::Status::Committed,
        "canonical succession still owns the Factory authority"
    );
    let (source, _, _) = handoff.bundle.draft.source.decode()?;
    crate::devnet::factory_operator::validate_live_custody(&rpc, &source, &session.contracts_dir)?;
    crate::admission::reconcile_native(&rpc, &session.admission_config, &session.contracts_dir)?;
    crate::devnet::factory_operator::verify_checkpoint(&rpc, &checkpoint)?;
    if handoff.successor_active {
        std::mem::swap(&mut session.journal, &mut handoff.alternate);
        handoff.successor_active = false;
    }
    session.save(path)?;
    session.inspect()
}
