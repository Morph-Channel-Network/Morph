use crate::{
    FACTORY_SIGNATURE_ENTRY_LEN, FACTORY_SIGNATURE_HEADER_LEN, FACTORY_SIGNATURE_WITNESS_VERSION,
    FactorySignatureWitness, Result, ScriptError, blake2b256, factory_participants_commitment,
    verify_factory_signatures_for_digest,
};

pub const MAGIC: &[u8; 8] = b"MORPHX05";
pub const VERSION: u16 = 2;
pub const PHASE_INITIAL_RECOVERY: u8 = 0;
pub const PHASE_PUBLISHED: u8 = 1;
pub const DOMAIN: &[u8] = b"CKB_MORPH_EXPERIMENTAL_ATOMIC_FACTORY_COMPACT_CERT_V2";
pub const MEMBER_COUNT: usize = 2;
pub const PAYOUT_SCRIPT_LEN: usize = 73;
pub const MEMBER_RECORDS_OFFSET: usize = 28;
pub const PAYOUT_SCRIPTS_OFFSET: usize = 158;
pub const VAULT_POINT_OFFSET: usize = 304;
pub const STATE_NUMBER_OFFSET: usize = 340;
pub const ALLOCATIONS_OFFSET: usize = 348;
pub const CERTIFICATE_LEN_OFFSET: usize = 364;
pub const CERTIFICATE_OFFSET: usize = 366;
pub const STATE_DATA_LEN: usize = CERTIFICATE_OFFSET + TWO_PARTY_CERT_LEN;
pub const TWO_PARTY_CERT_LEN: usize =
    FACTORY_SIGNATURE_HEADER_LEN + MEMBER_COUNT * FACTORY_SIGNATURE_ENTRY_LEN;

/// WO-MORPH-05 fixed two-party profile: static context and complete payout Scripts
/// remain in live State data; only values derivable from the executing Type Script
/// or pinned code identities are omitted.
#[derive(Clone, Copy)]
pub struct AtomicFactoryState<'a> {
    raw: &'a [u8],
}

impl<'a> AtomicFactoryState<'a> {
    pub fn parse(raw: &'a [u8]) -> Result<Self> {
        if raw.len() != STATE_DATA_LEN
            || &raw[..8] != MAGIC
            || read_u16(raw, 8) != VERSION
            || raw[10] > PHASE_PUBLISHED
            || raw[11] as usize != MEMBER_COUNT
            || read_u16(raw, CERTIFICATE_LEN_OFFSET) as usize != TWO_PARTY_CERT_LEN
        {
            return Err(ScriptError::MultiAssetEncoding);
        }

        let state = Self { raw };
        if state.challenge_blocks() == 0
            || state.carrier_capacity() == 0
            || state.member_id(0) >= state.member_id(1)
            || state.member_id(0) == [0; 32]
            || state.member_id(1) == [0; 32]
            || state.member_pubkey(0) == state.member_pubkey(1)
            || state.allocation_sum().is_none()
        {
            return Err(ScriptError::MultiAssetEncoding);
        }

        if state.phase() == PHASE_INITIAL_RECOVERY {
            if state.state_number() != 0 {
                return Err(ScriptError::MultiAssetEncoding);
            }
        } else if state.vault_outpoint() == [0; 36] || state.state_number() == 0 {
            return Err(ScriptError::MultiAssetEncoding);
        }
        Ok(state)
    }

    pub fn raw(&self) -> &'a [u8] {
        self.raw
    }
    pub fn phase(&self) -> u8 {
        self.raw[10]
    }
    pub fn challenge_blocks(&self) -> u64 {
        read_u64(self.raw, 12)
    }
    pub fn carrier_capacity(&self) -> u64 {
        read_u64(self.raw, 20)
    }
    pub fn member_id(&self, i: usize) -> &'a [u8] {
        let start = MEMBER_RECORDS_OFFSET + i * 65;
        &self.raw[start..start + 32]
    }
    pub fn member_pubkey(&self, i: usize) -> &'a [u8] {
        let start = MEMBER_RECORDS_OFFSET + i * 65 + 32;
        &self.raw[start..start + 33]
    }
    pub fn member_script(&self, i: usize) -> &'a [u8] {
        let start = PAYOUT_SCRIPTS_OFFSET + i * PAYOUT_SCRIPT_LEN;
        &self.raw[start..start + PAYOUT_SCRIPT_LEN]
    }
    pub fn participants_commitment(&self) -> [u8; 32] {
        factory_participants_commitment(
            MEMBER_COUNT as u8,
            &[
                (self.member_id(0), self.member_pubkey(0)),
                (self.member_id(1), self.member_pubkey(1)),
            ],
        )
    }
    pub fn vault_outpoint(&self) -> &'a [u8] {
        &self.raw[VAULT_POINT_OFFSET..VAULT_POINT_OFFSET + 36]
    }
    pub fn state_number(&self) -> u64 {
        read_u64(self.raw, STATE_NUMBER_OFFSET)
    }
    pub fn allocation(&self, i: usize) -> u64 {
        read_u64(self.raw, ALLOCATIONS_OFFSET + i * 8)
    }
    pub fn allocation_sum(&self) -> Option<u64> {
        self.allocation(0).checked_add(self.allocation(1))
    }
    pub fn certificate(&self) -> &'a [u8] {
        &self.raw[CERTIFICATE_OFFSET..]
    }

    pub fn certificate_digest(
        &self,
        anchor: &[u8; 32],
        deployment_hash: &[u8; 32],
        state_type_hash: &[u8; 32],
        vault_lock_code_hash: &[u8; 32],
        vault_lock_hash: &[u8; 32],
    ) -> [u8; 32] {
        let number = self.state_number().to_le_bytes();
        let first = self.allocation(0).to_le_bytes();
        let second = self.allocation(1).to_le_bytes();
        let custody_derivation = b"state-output-0/vault-output-1";
        blake2b256(&[
            DOMAIN,
            &self.raw[8..10],
            &self.raw[11..VAULT_POINT_OFFSET],
            anchor,
            deployment_hash,
            state_type_hash,
            vault_lock_code_hash,
            vault_lock_hash,
            custody_derivation,
            &number,
            &first,
            &second,
        ])
    }

    pub fn verify_certificate(
        &self,
        anchor: &[u8; 32],
        deployment_hash: &[u8; 32],
        state_type_hash: &[u8; 32],
        vault_lock_code_hash: &[u8; 32],
        vault_lock_hash: &[u8; 32],
    ) -> Result<()> {
        let witness = FactorySignatureWitness::parse(self.certificate())?;
        if witness.version() != FACTORY_SIGNATURE_WITNESS_VERSION
            || witness.count() as usize != MEMBER_COUNT
            || witness.threshold() as usize != MEMBER_COUNT
            || witness.participants_commitment() != self.participants_commitment()
        {
            return Err(ScriptError::ParticipantCommitmentMismatch);
        }
        for i in 0..MEMBER_COUNT {
            if witness.participant(i) != self.member_id(i)
                || witness.pubkey(i) != self.member_pubkey(i)
            {
                return Err(ScriptError::ParticipantCommitmentMismatch);
            }
        }
        let digest = self.certificate_digest(
            anchor,
            deployment_hash,
            state_type_hash,
            vault_lock_code_hash,
            vault_lock_hash,
        );
        verify_factory_signatures_for_digest(&digest, &witness)
    }

    pub fn immutable_context_matches(&self, other: &Self) -> bool {
        self.raw[8..10] == other.raw[8..10]
            && self.raw[11..VAULT_POINT_OFFSET] == other.raw[11..VAULT_POINT_OFFSET]
    }
}

fn read_u16(raw: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([raw[offset], raw[offset + 1]])
}
fn read_u64(raw: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(
        raw[offset..offset + 8]
            .try_into()
            .expect("validated compact State offset"),
    )
}
