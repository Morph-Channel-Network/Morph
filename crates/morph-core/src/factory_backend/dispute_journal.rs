use super::*;
use crate::{FactoryDisputeCertificate, FactoryDisputeProposal};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingDispute {
    proposal: FactoryDisputeProposal,
    reserved: bool,
    signatures: Vec<FactoryParticipantSignature>,
}

/// Old custody contexts stay available across reorgs. Any one context needs
/// only its latest complete vote and the following tentative vote.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DisputeHistory {
    source: MultiAssetOutPoint,
    #[serde(deserialize_with = "required_factory_option")]
    latest: Option<FactoryDisputeCertificate>,
    #[serde(deserialize_with = "required_factory_option")]
    pending: Option<PendingDispute>,
}

impl FactorySignerJournal {
    fn dispute_origin(
        &self,
        history: &DisputeHistory,
    ) -> FactoryBackendResult<&FactoryObservedCustody> {
        self.snapshot
            .observed
            .iter()
            .find(|entry| entry.custody.state_out_point == history.source)
            .ok_or(FactoryBackendError::WrongContext)
    }

    fn dispute_index(&self, custody: &FactoryCustody) -> FactoryBackendResult<Option<usize>> {
        let live = custody.state()?;
        for (index, history) in self.snapshot.disputes.iter().enumerate() {
            if self
                .dispute_origin(history)?
                .custody
                .state()?
                .same_custody(&live)
            {
                return Ok(Some(index));
            }
        }
        Ok(None)
    }

    fn opened_dispute(&self) -> FactoryBackendResult<&FactoryCustody> {
        let live = self.current().ok_or(FactoryBackendError::WrongContext)?;
        if live.challenge_since()?.is_none() || live.state()?.phase() != wire::FactoryPhase::Open {
            return Err(FactoryBackendError::WrongRole);
        }
        Ok(live)
    }

    fn ensure_dispute_writable(&self) -> FactoryBackendResult<()> {
        let live = self.opened_dispute()?;
        if self.snapshot.requests.iter().any(|entry| {
            entry.reservation_sequence.is_some()
                && entry.request.cooperative_base.is_some()
                && entry.request.source.as_ref() == Some(live)
        }) {
            return Err(FactoryBackendError::ConflictingVote);
        }
        Ok(())
    }

    /// Consult the complete local allocation before approving a cooperative
    /// spend. A pending signature exchange may already have escaped to peers.
    pub fn cooperative_base(&self) -> FactoryBackendResult<&[u8]> {
        let live = self.opened_dispute()?;
        if let Some(index) = self.dispute_index(live)? {
            let history = &self.snapshot.disputes[index];
            if history.pending.is_some() {
                return Err(FactoryBackendError::PendingRequest);
            }
            if let Some(latest) = &history.latest {
                return Ok(&latest.proposal.header);
            }
        }
        Ok(&live.header)
    }

    pub(super) fn validate_disputes(&self) -> FactoryBackendResult<()> {
        let mut contexts = BTreeSet::new();
        for history in &self.snapshot.disputes {
            let origin = self.dispute_origin(history)?;
            let custody = &origin.custody;
            let baseline = custody.state()?;
            if baseline.phase() != wire::FactoryPhase::Open
                || !contexts.insert(baseline.fields().outpoint_root)
                || (history.latest.is_none() && history.pending.is_none())
            {
                return Err(FactoryBackendError::WrongContext);
            }
            let (previous, rights) = if let Some(latest) = &history.latest {
                latest.validate(custody, self.members())?;
                let selected = latest.proposal.state()?;
                if selected.update_number() <= baseline.update_number() {
                    return Err(FactoryBackendError::WrongContext);
                }
                (selected, latest.proposal.rights.as_slice())
            } else {
                (baseline, origin.rights.as_slice())
            };
            if let Some(pending) = &history.pending {
                pending
                    .proposal
                    .validate_successor(custody, self.members(), &previous, rights)?;
                if pending.signatures.len() >= self.members().len()
                    || pending
                        .signatures
                        .windows(2)
                        .any(|pair| pair[0].participant >= pair[1].participant)
                {
                    return Err(FactoryBackendError::InvalidSignature);
                }
                for receipt in &pending.signatures {
                    if receipt.participant == self.local_participant() && !pending.reserved {
                        return Err(FactoryBackendError::UnreservedSignature);
                    }
                    pending
                        .proposal
                        .validate_receipt(custody, self.members(), receipt)?;
                }
            }
        }
        Ok(())
    }

    fn dispute_base(
        &self,
    ) -> FactoryBackendResult<(
        &FactoryCustody,
        wire::FactoryMultiAssetStateHeader<'_>,
        &[FactoryRight],
    )> {
        let live = self.opened_dispute()?;
        if let Some(index) = self.dispute_index(live)?
            && let Some(latest) = &self.snapshot.disputes[index].latest
        {
            return Ok((live, latest.proposal.state()?, &latest.proposal.rights));
        }
        Ok((
            live,
            live.state()?,
            self.current_rights()
                .ok_or(FactoryBackendError::WrongContext)?,
        ))
    }

    pub fn propose_dispute(
        &mut self,
        rights: Vec<FactoryRight>,
    ) -> FactoryBackendResult<FactoryDisputeProposal> {
        let (live, previous, previous_rights) = self.dispute_base()?;
        let proposal = FactoryDisputeProposal::prepare(
            live,
            self.members(),
            &previous,
            previous_rights,
            rights,
        )?;
        self.accept_dispute(proposal.clone())?;
        Ok(proposal)
    }

    pub fn accept_dispute(&mut self, proposal: FactoryDisputeProposal) -> FactoryBackendResult<()> {
        self.validate()?;
        self.ensure_dispute_writable()?;
        let (live, previous, previous_rights) = self.dispute_base()?;
        proposal.validate_successor(live, self.members(), &previous, previous_rights)?;
        let index = self.dispute_index(live)?;
        let pending = PendingDispute {
            proposal,
            reserved: false,
            signatures: vec![],
        };
        match index {
            Some(index) => {
                let history = &mut self.snapshot.disputes[index];
                match &history.pending {
                    Some(saved) if saved.proposal != pending.proposal => {
                        Err(FactoryBackendError::ConflictingVote)
                    }
                    Some(_) => Ok(()),
                    None => {
                        history.pending = Some(pending);
                        Ok(())
                    }
                }
            }
            None => {
                self.snapshot.disputes.push(DisputeHistory {
                    source: live.state_out_point.clone(),
                    latest: None,
                    pending: Some(pending),
                });
                Ok(())
            }
        }
    }

    pub fn reserve_dispute_signature(&mut self) -> FactoryBackendResult<Bytes32> {
        self.validate()?;
        self.ensure_dispute_writable()?;
        let live = self.opened_dispute()?;
        let index = self
            .dispute_index(live)?
            .ok_or(FactoryBackendError::UnknownRequest)?;
        let digest = self.snapshot.disputes[index]
            .pending
            .as_ref()
            .ok_or(FactoryBackendError::UnknownRequest)?
            .proposal
            .signing_digest(live)?;
        let pending = self.snapshot.disputes[index]
            .pending
            .as_mut()
            .ok_or(FactoryBackendError::UnknownRequest)?;
        pending.reserved = true;
        Ok(digest)
    }

    pub fn record_dispute_signature(
        &mut self,
        receipt: FactoryParticipantSignature,
    ) -> FactoryBackendResult<bool> {
        self.validate()?;
        let live = self.current().ok_or(FactoryBackendError::WrongContext)?;
        let index = self
            .dispute_index(live)?
            .ok_or(FactoryBackendError::UnknownRequest)?;
        let history = &self.snapshot.disputes[index];
        if history
            .latest
            .as_ref()
            .is_some_and(|latest| latest.signatures.contains(&receipt))
        {
            return Ok(true);
        }
        let mut pending = history
            .pending
            .clone()
            .ok_or(FactoryBackendError::UnknownRequest)?;
        if receipt.participant == self.local_participant() && !pending.reserved {
            return Err(FactoryBackendError::UnreservedSignature);
        }
        pending
            .proposal
            .validate_receipt(live, self.members(), &receipt)?;
        let participant = receipt.participant;
        match pending
            .signatures
            .binary_search_by_key(&participant, |saved| saved.participant)
        {
            Ok(index) if pending.signatures[index] == receipt => return Ok(false),
            Ok(_) => return Err(FactoryBackendError::InvalidSignature),
            Err(index) => pending.signatures.insert(index, receipt),
        }
        if pending.signatures.len() == self.members().len() {
            let complete = FactoryDisputeCertificate {
                proposal: pending.proposal,
                signatures: pending.signatures,
            };
            complete.validate(live, self.members())?;
            let history = &mut self.snapshot.disputes[index];
            history.latest = Some(complete);
            history.pending = None;
            return Ok(true);
        }
        self.snapshot.disputes[index].pending = Some(pending);
        Ok(false)
    }

    /// Recover the exact receipt already stored by this signer. No key is
    /// needed after an interrupted exchange or after a challenge starts.
    pub fn local_dispute_receipt(
        &self,
        digest: &Bytes32,
    ) -> FactoryBackendResult<&FactoryParticipantSignature> {
        let live = self.current().ok_or(FactoryBackendError::WrongContext)?;
        let history = self
            .dispute_index(live)?
            .and_then(|index| self.snapshot.disputes.get(index))
            .ok_or(FactoryBackendError::UnknownRequest)?;
        let sources = history
            .pending
            .iter()
            .map(|vote| (&vote.proposal, vote.signatures.as_slice()))
            .chain(
                history
                    .latest
                    .iter()
                    .map(|vote| (&vote.proposal, vote.signatures.as_slice())),
            );
        for (proposal, signatures) in sources {
            if &proposal.signing_digest(live)? == digest {
                return signatures
                    .iter()
                    .find(|receipt| receipt.participant == self.local_participant())
                    .ok_or(FactoryBackendError::UnreservedSignature);
            }
        }
        Err(FactoryBackendError::UnknownRequest)
    }

    /// Restore a co-signed allocation from any member's complete package.
    /// A package cannot create local signing authority or overwrite a vote.
    pub fn import_dispute_certificate(
        &mut self,
        certificate: FactoryDisputeCertificate,
    ) -> FactoryBackendResult<()> {
        self.validate()?;
        let live = self.current().ok_or(FactoryBackendError::WrongContext)?;
        certificate.validate(live, self.members())?;
        let index = self
            .dispute_index(live)?
            .ok_or(FactoryBackendError::UnknownRequest)?;
        let history = &self.snapshot.disputes[index];
        if history.latest.as_ref() == Some(&certificate) {
            return Ok(());
        }
        let pending = history
            .pending
            .as_ref()
            .ok_or(FactoryBackendError::UnknownRequest)?;
        if !pending.reserved || pending.proposal != certificate.proposal {
            return Err(FactoryBackendError::UnreservedSignature);
        }
        if !pending
            .signatures
            .iter()
            .all(|known| certificate.signatures.contains(known))
        {
            return Err(FactoryBackendError::ConflictingVote);
        }
        let history = &mut self.snapshot.disputes[index];
        history.latest = Some(certificate);
        history.pending = None;
        Ok(())
    }

    /// Recover from a verified publication using the proposal data kept
    /// before signing. The on-chain certificate carries the missing receipts.
    pub fn import_dispute_publication(
        &mut self,
        header: &[u8],
        signatures: Vec<FactoryParticipantSignature>,
    ) -> FactoryBackendResult<()> {
        let live = self.current().ok_or(FactoryBackendError::WrongContext)?;
        let history = self
            .dispute_index(live)?
            .and_then(|index| self.snapshot.disputes.get(index))
            .ok_or(FactoryBackendError::UnknownRequest)?;
        let known = history
            .pending
            .iter()
            .map(|pending| &pending.proposal)
            .chain(history.latest.iter().map(|latest| &latest.proposal))
            .find(|proposal| proposal.header == header)
            .ok_or(FactoryBackendError::InvalidRights)?
            .clone();
        self.import_dispute_certificate(FactoryDisputeCertificate {
            proposal: known,
            signatures,
        })
    }

    /// Validate the digest before recording a receipt, including a retry after
    /// a previously imported receipt completed the certificate.
    pub fn add_dispute_receipt(
        &mut self,
        digest: &Bytes32,
        receipt: FactoryParticipantSignature,
    ) -> FactoryBackendResult<bool> {
        let live = self.current().ok_or(FactoryBackendError::WrongContext)?;
        if let Some(latest) = self.latest_dispute_certificate()?
            && &latest.proposal.signing_digest(live)? == digest
            && latest.signatures.contains(&receipt)
        {
            return Ok(true);
        }
        if &self.pending_dispute_digest()? != digest {
            return Err(FactoryBackendError::WrongContext);
        }
        self.record_dispute_signature(receipt)
    }

    pub fn latest_dispute_certificate(
        &self,
    ) -> FactoryBackendResult<Option<&FactoryDisputeCertificate>> {
        let live = self.current().ok_or(FactoryBackendError::WrongContext)?;
        Ok(self
            .dispute_index(live)?
            .and_then(|index| self.snapshot.disputes[index].latest.as_ref()))
    }

    pub fn pending_dispute_digest(&self) -> FactoryBackendResult<Bytes32> {
        let live = self.current().ok_or(FactoryBackendError::WrongContext)?;
        let index = self
            .dispute_index(live)?
            .ok_or(FactoryBackendError::UnknownRequest)?;
        self.snapshot.disputes[index]
            .pending
            .as_ref()
            .ok_or(FactoryBackendError::UnknownRequest)?
            .proposal
            .signing_digest(live)
    }
}
