//! Bounded, versioned wire model for phase-aware Factory rights adjudication.
use crate::multi_asset::{
    MultiAssetId, MultiAssetVaultManifest, multi_asset_outpoint_set_commitment,
};
use crate::{
    FactoryRight, FactorySignatureWitness, Result, ScriptError, blake2b256,
    factory_rights_sparse_root, read_u16, read_u64, verify_factory_signatures_for_digest,
};

pub const FACTORY_ADJUDICATION_MAGIC: &[u8; 8] = b"MORPHFA!";
pub const FACTORY_ADJUDICATION_FORMAT: u16 = 1;
pub const FACTORY_ADJUDICATION_HEADER_LEN: usize = 64;
pub const FACTORY_ADJUDICATION_MEMBER_COUNT: usize = 3;
pub const FACTORY_ADJUDICATION_RIGHTS_LEN: usize =
    FACTORY_ADJUDICATION_MEMBER_COUNT * crate::FACTORY_RIGHT_LEN;
pub const FACTORY_ADJUDICATION_POLICY_DOMAIN: &[u8] = b"CKB_MORPH_FACTORY_CHALLENGE_POLICY_V1";
pub const FACTORY_ADJUDICATION_OPEN_DOMAIN: &[u8] = b"CKB_MORPH_FACTORY_EPOCH_OPEN_V1";
pub const FACTORY_ADJUDICATION_CERTIFICATE_DOMAIN: &[u8] =
    b"CKB_MORPH_FACTORY_EPOCH_CERTIFICATE_V1";
pub const FACTORY_ADJUDICATION_OPEN: u16 = 1;
pub const FACTORY_ADJUDICATION_FALLBACK: u16 = 2;
pub const FACTORY_ADJUDICATION_PUBLISH: u16 = 3;
pub const FACTORY_ADJUDICATION_CORRECT: u16 = 4;
pub const FACTORY_ADJUDICATION_MATURE: u16 = 5;

fn bad<T>() -> Result<T> {
    Err(ScriptError::FactoryMultiAssetPartitionMismatch)
}

#[derive(Debug, Clone, Copy)]
pub struct FactoryAdjudicationWitness<'a> {
    raw: &'a [u8],
    operation: u16,
    challenge_blocks: u64,
    manifest: MultiAssetVaultManifest<'a>,
    points: &'a [u8],
    rights: &'a [u8],
    signatures: Option<FactorySignatureWitness<'a>>,
}

impl<'a> FactoryAdjudicationWitness<'a> {
    pub fn parse(raw: &'a [u8]) -> Result<Self> {
        if raw.len() < FACTORY_ADJUDICATION_HEADER_LEN
            || raw.len()
                > FACTORY_ADJUDICATION_HEADER_LEN
                    + 780
                    + 8 * 36
                    + FACTORY_ADJUDICATION_RIGHTS_LEN
                    + crate::factory_signature_witness_len(3)
            || raw.get(..8) != Some(FACTORY_ADJUDICATION_MAGIC.as_slice())
            || read_u16(raw, 8) != FACTORY_ADJUDICATION_FORMAT
            || !(FACTORY_ADJUDICATION_OPEN..=FACTORY_ADJUDICATION_MATURE)
                .contains(&read_u16(raw, 10))
            || read_u16(raw, 26) != 0
            || raw[28..64] == [0; 36]
        {
            return Err(ScriptError::FactoryReducedProofEncoding);
        }
        let operation = read_u16(raw, 10);
        let challenge_blocks = read_u64(raw, 12);
        let manifest_len = read_u16(raw, 20) as usize;
        let point_count = read_u16(raw, 22) as usize;
        let signature_len = read_u16(raw, 24) as usize;
        if manifest_len > 780 || point_count > 8 || !(1..=1_000_000).contains(&challenge_blocks) {
            return Err(ScriptError::FactoryReducedProofEncoding);
        }
        let manifest_end = FACTORY_ADJUDICATION_HEADER_LEN
            .checked_add(manifest_len)
            .ok_or(ScriptError::FactoryReducedProofEncoding)?;
        let points_end = manifest_end
            .checked_add(
                point_count
                    .checked_mul(36)
                    .ok_or(ScriptError::FactoryReducedProofEncoding)?,
            )
            .ok_or(ScriptError::FactoryReducedProofEncoding)?;
        let rights_end = points_end
            .checked_add(FACTORY_ADJUDICATION_RIGHTS_LEN)
            .ok_or(ScriptError::FactoryReducedProofEncoding)?;
        if rights_end.checked_add(signature_len) != Some(raw.len()) {
            return Err(ScriptError::FactoryReducedProofEncoding);
        }
        let manifest =
            MultiAssetVaultManifest::parse(&raw[FACTORY_ADJUDICATION_HEADER_LEN..manifest_end])?;
        if point_count != manifest.count() {
            return Err(ScriptError::FactoryReducedProofEncoding);
        }
        let points = &raw[manifest_end..points_end];
        let rights = &raw[points_end..rights_end];
        let signature_required = matches!(
            operation,
            FACTORY_ADJUDICATION_OPEN | FACTORY_ADJUDICATION_PUBLISH | FACTORY_ADJUDICATION_CORRECT
        );
        if signature_required != (signature_len != 0)
            || (signature_required && signature_len != crate::factory_signature_witness_len(3))
        {
            return Err(ScriptError::ParticipantWitnessEncoding);
        }
        let signatures = if signature_len == 0 {
            None
        } else {
            Some(FactorySignatureWitness::parse(&raw[rights_end..])?)
        };
        Ok(Self {
            raw,
            operation,
            challenge_blocks,
            manifest,
            points,
            rights,
            signatures,
        })
    }

    pub fn operation(&self) -> u16 {
        self.operation
    }
    pub fn state_outpoint(&self) -> &'a [u8] {
        &self.raw[28..64]
    }
    pub fn challenge_blocks(&self) -> u64 {
        self.challenge_blocks
    }
    pub fn manifest(&self) -> &MultiAssetVaultManifest<'a> {
        &self.manifest
    }
    pub fn points(&self) -> &'a [u8] {
        self.points
    }
    pub fn rights(&self) -> &'a [u8] {
        self.rights
    }
    pub fn signatures(&self) -> Option<&FactorySignatureWitness<'a>> {
        self.signatures.as_ref()
    }

    pub fn policy_commitment(&self) -> [u8; 32] {
        blake2b256(&[
            FACTORY_ADJUDICATION_POLICY_DOMAIN,
            &self.challenge_blocks.to_le_bytes(),
        ])
    }

    pub fn verify_custody(&self, header: &super::FactoryMultiAssetStateHeader<'_>) -> Result<()> {
        if self.manifest.count() != header.vault_count()
            || self.manifest.commitment().as_slice() != header.content_root()
            || multi_asset_outpoint_set_commitment(
                header.content_root(),
                header.vault_count(),
                self.points,
            )?
            .as_slice()
                != header.outpoint_root()
        {
            return bad();
        }
        Ok(())
    }

    /// Validate exactly one native CKB ReserveClaim per fixed member. For
    /// unsigned fallback/maturity frames, equality to the previously
    /// authenticated root carries membership authorization forward.
    pub fn verify_allocation(
        &self,
        expected_root: &[u8],
        signatures: Option<&FactorySignatureWitness<'_>>,
    ) -> Result<()> {
        if expected_root.len() != 32
            || factory_rights_sparse_root(self.rights)?.as_slice() != expected_root
            || self.manifest.count() != 1
        {
            return bad();
        }
        let backing = self.manifest.entry(0)?;
        if backing.asset != MultiAssetId::CKB {
            return bad();
        }
        let mut total = 0u128;
        let mut previous_owner: Option<&[u8]> = None;
        for i in 0..FACTORY_ADJUDICATION_MEMBER_COUNT {
            let start = i * crate::FACTORY_RIGHT_LEN;
            let right = FactoryRight::parse(&self.rights[start..start + crate::FACTORY_RIGHT_LEN])?;
            if right.kind() != crate::FACTORY_RIGHT_KIND_RESERVE_CLAIM
                || right.asset_present() != 0
                || right.asset_type() != [0; 32]
                || right.subchannel() != [0; 32]
                || right.participant() == [0; 32]
                || previous_owner.is_some_and(|owner| owner >= right.participant())
            {
                return bad();
            }
            if let Some(signatures) = signatures {
                if signatures.count() != 3 || signatures.participant(i) != right.participant() {
                    return Err(ScriptError::ParticipantCommitmentMismatch);
                }
            }
            previous_owner = Some(right.participant());
            total = total
                .checked_add(right.quantity())
                .ok_or(ScriptError::MultiAssetCapacityMismatch)?;
        }
        if total > backing.allocation.business_ckb as u128 {
            return Err(ScriptError::MultiAssetCapacityMismatch);
        }
        Ok(())
    }

    pub fn certificate_digest(
        &self,
        header: &super::FactoryMultiAssetStateHeader<'_>,
        epoch_id: &[u8],
        sequence: u64,
        deployment_hash: &[u8],
    ) -> Result<[u8; 32]> {
        if epoch_id.len() != 32 || deployment_hash.len() != 32 || sequence == 0 {
            return bad();
        }
        Ok(blake2b256(&[
            FACTORY_ADJUDICATION_CERTIFICATE_DOMAIN,
            header.chain_id(),
            header.factory_id(),
            deployment_hash,
            header.participants_commitment(),
            epoch_id,
            header.content_root(),
            header.outpoint_root(),
            header.challenge_policy_commitment(),
            &header.vault_count().to_le_bytes(),
            &self.challenge_blocks.to_le_bytes(),
            header.opening_rights_root(),
            &sequence.to_le_bytes(),
            &crate::factory_rights_sparse_root(self.rights)?,
        ]))
    }

    pub fn verify_certificate_signatures(
        &self,
        digest: &[u8; 32],
        expected_participants: &[u8],
    ) -> Result<()> {
        let signatures = self
            .signatures
            .ok_or(ScriptError::ParticipantWitnessMissing)?;
        if signatures.participants_commitment().as_slice() != expected_participants {
            return Err(ScriptError::ParticipantCommitmentMismatch);
        }
        verify_factory_signatures_for_digest(digest, &signatures)
    }

    pub fn opening_digest(
        &self,
        epoch_id: &[u8; 32],
        transaction_hash: &[u8; 32],
        consumed_state_outpoint: &[u8],
        state_lock_hash: &[u8],
        factory_type_hash: &[u8],
        state_carrier: u64,
    ) -> Result<[u8; 32]> {
        if consumed_state_outpoint.len() != 36
            || state_lock_hash.len() != 32
            || factory_type_hash.len() != 32
        {
            return bad();
        }
        Ok(blake2b256(&[
            FACTORY_ADJUDICATION_OPEN_DOMAIN,
            epoch_id,
            transaction_hash,
            consumed_state_outpoint,
            state_lock_hash,
            factory_type_hash,
            &state_carrier.to_le_bytes(),
            &self.challenge_blocks.to_le_bytes(),
            self.rights,
            self.manifest.commitment().as_slice(),
            self.points,
        ]))
    }

    pub fn raw(&self) -> &'a [u8] {
        self.raw
    }
}
