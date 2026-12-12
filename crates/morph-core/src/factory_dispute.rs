//! Portable allocation votes for a Factory with a committed challenge delay.
use ckb_types::{packed, prelude::*};
use k256::ecdsa::{Signature, VerifyingKey, signature::hazmat::PrehashVerifier};
use morph_script_common::factory_multi_asset as wire;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use crate::{
    Bytes32, FactoryBackendError, FactoryBackendResult, FactoryCustody, FactoryParticipantKey,
    FactoryParticipantSignature, FactoryRight, FactoryRightKind,
    encode_factory_all_participant_signatures, factory_membership_commitment,
    factory_right_sparse_root, validate_factory_initial_rights,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FactoryDisputeProposal {
    pub header: Vec<u8>,
    pub rights: Vec<FactoryRight>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FactoryDisputeCertificate {
    pub proposal: FactoryDisputeProposal,
    pub signatures: Vec<FactoryParticipantSignature>,
}

impl FactoryCustody {
    pub fn challenge_since(&self) -> FactoryBackendResult<Option<u64>> {
        let script = packed::Script::from_slice(&self.state_type)
            .map_err(|_| FactoryBackendError::InvalidCustody)?;
        let args = script.args().raw_data();
        Ok(wire::FactoryTypeProfile::parse(&args)?.challenge_since)
    }

    fn dispute_authority_hash(&self) -> Result<Bytes32, FactoryBackendError> {
        if self.challenge_since()?.is_none() {
            return Err(FactoryBackendError::WrongRole);
        }
        Ok(crate::blake2b256(&self.state_type))
    }
}

impl FactoryDisputeProposal {
    pub fn prepare(
        custody: &FactoryCustody,
        members: &[FactoryParticipantKey],
        previous_header: &wire::FactoryMultiAssetStateHeader,
        previous_rights: &[FactoryRight],
        rights: Vec<FactoryRight>,
    ) -> FactoryBackendResult<Self> {
        let mut fields = previous_header.fields();
        fields.phase = wire::FactoryPhase::Challenging;
        fields.update_number = fields
            .update_number
            .checked_add(1)
            .ok_or(FactoryBackendError::WrongContext)?;
        fields.state_root =
            factory_right_sparse_root(&rights).map_err(|_| FactoryBackendError::InvalidRights)?;
        let proposal = Self {
            header: fields.encode()?.to_vec(),
            rights,
        };
        proposal.validate_successor(custody, members, previous_header, previous_rights)?;
        Ok(proposal)
    }

    pub fn state(&self) -> FactoryBackendResult<wire::FactoryMultiAssetStateHeader<'_>> {
        Ok(wire::FactoryMultiAssetStateHeader::parse(&self.header)?)
    }

    pub fn signing_digest(&self, custody: &FactoryCustody) -> FactoryBackendResult<Bytes32> {
        Ok(self
            .state()?
            .dispute_vote_digest(&custody.dispute_authority_hash()?)?)
    }

    fn validate_snapshot(
        &self,
        custody: &FactoryCustody,
        members: &[FactoryParticipantKey],
    ) -> FactoryBackendResult<()> {
        custody.validate()?;
        self.signing_digest(custody)?;
        let old = custody.state()?;
        let new = self.state()?;
        if !old.same_identity(&new)
            || !old.same_custody(&new)
            || old.access_manifest_root() != new.access_manifest_root()
            || old.non_interference_digest() != new.non_interference_digest()
        {
            return Err(FactoryBackendError::WrongContext);
        }
        if new.participants_commitment() != factory_membership_commitment(members)? {
            return Err(FactoryBackendError::InvalidMembers);
        }
        validate_factory_initial_rights(members, &custody.manifest, &self.rights)?;
        validate_dispute_claim_backing(&custody.manifest, &self.rights)?;
        if new.state_root()
            != factory_right_sparse_root(&self.rights)
                .map_err(|_| FactoryBackendError::InvalidRights)?
        {
            return Err(FactoryBackendError::InvalidRights);
        }
        Ok(())
    }

    pub fn validate_successor(
        &self,
        custody: &FactoryCustody,
        members: &[FactoryParticipantKey],
        previous: &wire::FactoryMultiAssetStateHeader,
        previous_rights: &[FactoryRight],
    ) -> FactoryBackendResult<()> {
        self.validate_snapshot(custody, members)?;
        let base = custody.state()?;
        let target = self.state()?;
        if base.phase() != wire::FactoryPhase::Open
            || !base.same_identity(previous)
            || !base.same_custody(previous)
            || previous.update_number().checked_add(1) != Some(target.update_number())
            || target.update_number() <= base.update_number()
            || previous.state_root()
                != factory_right_sparse_root(previous_rights)
                    .map_err(|_| FactoryBackendError::InvalidRights)?
        {
            return Err(FactoryBackendError::WrongContext);
        }
        if previous_rights.len() != self.rights.len() || previous_rights == self.rights {
            return Err(FactoryBackendError::InvalidRights);
        }
        for (before, after) in previous_rights.iter().zip(&self.rights) {
            if before.id != after.id
                || (before.id.kind != FactoryRightKind::ReserveClaim && before != after)
            {
                return Err(FactoryBackendError::InvalidRights);
            }
        }
        if claim_totals(previous_rights)? != claim_totals(&self.rights)? {
            return Err(FactoryBackendError::InvalidRights);
        }
        Ok(())
    }

    pub(crate) fn validate_receipt(
        &self,
        custody: &FactoryCustody,
        members: &[FactoryParticipantKey],
        receipt: &FactoryParticipantSignature,
    ) -> FactoryBackendResult<()> {
        if !members.iter().any(|member| {
            member.participant == receipt.participant && member.pubkey_sec1 == receipt.pubkey_sec1
        }) {
            return Err(FactoryBackendError::InvalidMembers);
        }
        let key = VerifyingKey::from_sec1_bytes(&receipt.pubkey_sec1)
            .map_err(|_| FactoryBackendError::InvalidSignature)?;
        let signature = Signature::from_slice(&receipt.signature)
            .map_err(|_| FactoryBackendError::InvalidSignature)?;
        key.verify_prehash(&self.signing_digest(custody)?, &signature)
            .map_err(|_| FactoryBackendError::InvalidSignature)
    }
}

impl FactoryDisputeCertificate {
    /// Check the complete root preimage and signatures. This can be called
    /// against an already published State from the same immutable custody set.
    pub fn validate(
        &self,
        custody: &FactoryCustody,
        members: &[FactoryParticipantKey],
    ) -> FactoryBackendResult<()> {
        self.proposal.validate_snapshot(custody, members)?;
        let signature_bytes = encode_factory_all_participant_signatures(&self.signatures)?;
        let signatures = morph_script_common::FactorySignatureWitness::parse(&signature_bytes)?;
        self.proposal
            .state()?
            .verify_dispute_vote(&custody.dispute_authority_hash()?, &signatures)?;
        Ok(())
    }

    pub fn publish_witness(
        &self,
        custody: &FactoryCustody,
        members: &[FactoryParticipantKey],
    ) -> FactoryBackendResult<Vec<u8>> {
        self.validate(custody, members)?;
        let live = custody.state()?;
        if live.phase() == wire::FactoryPhase::Selected
            || self.proposal.state()?.update_number() <= live.update_number()
        {
            return Err(FactoryBackendError::WrongContext);
        }
        Ok(crate::encode_factory_multi_asset_state_witness(
            wire::FACTORY_STATE_WITNESS_PUBLISH_VOTE,
            &custody.manifest,
            &custody.vault_outpoints,
            &self.signatures,
        )?)
    }
}

fn claim_totals(rights: &[FactoryRight]) -> FactoryBackendResult<BTreeMap<Option<Bytes32>, u128>> {
    let mut totals = BTreeMap::new();
    for right in rights
        .iter()
        .filter(|right| right.id.kind == FactoryRightKind::ReserveClaim)
    {
        let total = totals.entry(right.id.asset_type).or_insert(0u128);
        *total = total
            .checked_add(right.quantity)
            .ok_or(FactoryBackendError::InvalidRights)?;
    }
    Ok(totals)
}

/// CKB claims fit the business lane, so spending all claims can leave the
/// committed Vault reserves occupied. Token claims remain separate by Type via
/// the normal full-snapshot admission. Payout occupied capacity remains subject
/// to the existing reduced transition checks, including an external top-up.
pub fn validate_dispute_claim_backing(
    manifest: &crate::MultiAssetManifest,
    rights: &[FactoryRight],
) -> FactoryBackendResult<()> {
    let business = manifest.vaults.iter().try_fold(0u64, |total, vault| {
        total
            .checked_add(vault.value.business_ckb)
            .ok_or(FactoryBackendError::InvalidRights)
    })?;
    let ckb = claim_totals(rights)?.get(&None).copied().unwrap_or(0);
    if ckb > u128::from(business) {
        return Err(FactoryBackendError::InvalidRights);
    }
    Ok(())
}
