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
        let live = self.opened_dispute()?;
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

    pub fn latest_dispute_certificate(
        &self,
    ) -> FactoryBackendResult<Option<&FactoryDisputeCertificate>> {
        let live = self.current().ok_or(FactoryBackendError::WrongContext)?;
        Ok(self
            .dispute_index(live)?
            .and_then(|index| self.snapshot.disputes[index].latest.as_ref()))
    }

    pub fn pending_dispute_digest(&self) -> FactoryBackendResult<Bytes32> {
        let live = self.opened_dispute()?;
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
