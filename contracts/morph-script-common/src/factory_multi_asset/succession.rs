//! Exact retirement and successor recovery for a voluntary CKB Factory exit.
use super::{FactoryMultiAssetStateHeader, FactoryPhase};
use crate::multi_asset::{MultiAssetId, MultiAssetVaultManifest};
use crate::{
    FACTORY_MAX_PARTICIPANTS, FACTORY_RIGHT_KIND_RESERVE_CLAIM, FACTORY_RIGHT_LEN, FactoryRight,
    FactorySignatureWitness, Result, ScriptError, blake2b256, factory_key_bit, factory_right_key,
    factory_right_leaf_hash, factory_right_node_hash, factory_signature_witness_len,
    factory_sparse_empty_hashes, read_u16, verify_factory_signatures_for_digest,
};

pub const FACTORY_SUCCESSION_MAGIC: &[u8; 8] = b"MORPHFU!";
const RETIREMENT: &[u8] = b"CKB_MORPH_FACTORY_SUCCESSION_RETIRE_V1";
const RECOVERY: &[u8] = b"CKB_MORPH_FACTORY_SUCCESSION_RECOVERY_V1";
const PREFIX: usize = 16;

#[derive(Clone, Copy)]
pub enum FactorySuccessionRole {
    Retirement,
    Recovery,
}

pub fn factory_succession_digest(
    role: FactorySuccessionRole,
    transaction_hash: &[u8; 32],
    terms: &[u8],
) -> [u8; 32] {
    let domain = match role {
        FactorySuccessionRole::Retirement => RETIREMENT,
        FactorySuccessionRole::Recovery => RECOVERY,
    };
    blake2b256(&[domain, transaction_hash, terms])
}

pub fn verify_factory_succession_recovery(
    tx_hash: &[u8; 32],
    terms: &[u8],
    signatures: &FactorySignatureWitness,
) -> Result<()> {
    verify_factory_signatures_for_digest(
        &factory_succession_digest(FactorySuccessionRole::Recovery, tx_hash, terms),
        signatures,
    )
}

pub struct FactorySuccessionWitness<'a> {
    terms: &'a [u8],
    pub source: MultiAssetVaultManifest<'a>,
    pub successor: MultiAssetVaultManifest<'a>,
    rights: &'a [u8],
    pub retiring: FactorySignatureWitness<'a>,
    pub recovering: FactorySignatureWitness<'a>,
}

fn invalid<T>() -> Result<T> {
    Err(ScriptError::FactoryMultiAssetPartitionMismatch)
}

pub fn encode_factory_succession_terms(
    old_manifest: &[u8],
    new_manifest: &[u8],
    rights: &[u8],
) -> Result<alloc::vec::Vec<u8>> {
    let count = rights.len() / FACTORY_RIGHT_LEN;
    if count * FACTORY_RIGHT_LEN != rights.len()
        || !(3..=FACTORY_MAX_PARTICIPANTS as usize).contains(&count)
    {
        return invalid();
    }
    let old_len = u16::try_from(old_manifest.len()).map_err(|_| ScriptError::Encoding)?;
    let new_len = u16::try_from(new_manifest.len()).map_err(|_| ScriptError::Encoding)?;
    let mut terms = alloc::vec::Vec::with_capacity(
        PREFIX + rights.len() + old_manifest.len() + new_manifest.len(),
    );
    terms.extend_from_slice(FACTORY_SUCCESSION_MAGIC);
    terms.extend_from_slice(&1u16.to_le_bytes());
    terms.extend_from_slice(&old_len.to_le_bytes());
    terms.extend_from_slice(&new_len.to_le_bytes());
    terms.extend_from_slice(&[count as u8, 0]);
    terms.extend_from_slice(old_manifest);
    terms.extend_from_slice(new_manifest);
    terms.extend_from_slice(rights);
    Ok(terms)
}

impl<'a> FactorySuccessionWitness<'a> {
    pub fn parse(raw: &'a [u8]) -> Result<Self> {
        if raw.len() < PREFIX
            || !raw.starts_with(FACTORY_SUCCESSION_MAGIC)
            || read_u16(raw, 8) != 1
            || raw[15] != 0
        {
            return invalid();
        }
        let count = raw[14];
        if !(3..=FACTORY_MAX_PARTICIPANTS).contains(&count) {
            return invalid();
        }
        let old_end = PREFIX + usize::from(read_u16(raw, 10));
        let manifests_end = old_end + usize::from(read_u16(raw, 12));
        let terms_end = manifests_end + usize::from(count) * FACTORY_RIGHT_LEN;
        let old_sig_end = terms_end + factory_signature_witness_len(count);
        if raw.len() != old_sig_end + factory_signature_witness_len(count - 1) {
            return invalid();
        }
        let source = MultiAssetVaultManifest::parse(&raw[PREFIX..old_end])?;
        let successor = MultiAssetVaultManifest::parse(&raw[old_end..manifests_end])?;
        for manifest in [&source, &successor] {
            if manifest.count() != 1 || manifest.entry(0)?.asset != MultiAssetId::CKB {
                return invalid();
            }
        }
        Ok(Self {
            terms: &raw[..terms_end],
            source,
            successor,
            rights: &raw[manifests_end..terms_end],
            retiring: FactorySignatureWitness::parse(&raw[terms_end..old_sig_end])?,
            recovering: FactorySignatureWitness::parse(&raw[old_sig_end..])?,
        })
    }

    /// Return the complete departing claim and authenticate the retained
    /// allocation. One canonical CKB ReserveClaim per member is admitted.
    pub fn validate_allocations(
        &self,
        old: &FactoryMultiAssetStateHeader,
        new: &FactoryMultiAssetStateHeader,
    ) -> Result<u64> {
        if old.phase() != FactoryPhase::Selected
            || !old.vaults_are_bound()
            || new.phase() != FactoryPhase::Open
            || new.vaults_are_bound()
            || new.update_number() != 0
            || old.factory_id() == new.factory_id()
            || old.chain_id() != new.chain_id()
            || old.challenge_policy_commitment() != new.challenge_policy_commitment()
            || old.access_manifest_root() != new.access_manifest_root()
            || old.vault_count() != 1
            || new.vault_count() != 1
            || old.content_root() != self.source.commitment()
            || new.content_root() != self.successor.commitment()
            || old.participants_commitment() != self.retiring.participants_commitment()
            || new.participants_commitment() != self.recovering.participants_commitment()
        {
            return invalid();
        }
        let mut retained = alloc::vec::Vec::with_capacity(self.rights.len() - FACTORY_RIGHT_LEN);
        let mut removed = None;
        let mut survivor = 0;
        let mut retained_total = 0u64;
        for (i, raw) in self.rights.chunks_exact(FACTORY_RIGHT_LEN).enumerate() {
            let right = FactoryRight::parse(raw)?;
            if right.participant() != self.retiring.participant(i)
                || right.kind() != FACTORY_RIGHT_KIND_RESERVE_CLAIM
                || right.subchannel() != [0; 32]
                || right.asset_present() != 0
            {
                return invalid();
            }
            let claim = u64::try_from(right.quantity())
                .map_err(|_| ScriptError::MultiAssetCapacityMismatch)?;
            if survivor < usize::from(self.recovering.count())
                && self.retiring.participant(i) == self.recovering.participant(survivor)
                && self.retiring.pubkey(i) == self.recovering.pubkey(survivor)
            {
                retained.extend_from_slice(raw);
                retained_total = retained_total
                    .checked_add(claim)
                    .ok_or(ScriptError::MultiAssetCapacityMismatch)?;
                survivor += 1;
            } else if removed.replace(claim).is_some() {
                return invalid();
            }
        }
        let leaving = removed.ok_or(ScriptError::ParticipantCommitmentMismatch)?;
        let before = self.source.entry(0)?.allocation;
        let after = self.successor.entry(0)?.allocation;
        if survivor != usize::from(self.recovering.count())
            || succession_rights_root(self.rights)? != old.state_root()
            || succession_rights_root(&retained)? != new.state_root()
            || before.reserve != after.reserve
            || before.business_ckb.checked_sub(leaving) != Some(after.business_ckb)
            || retained_total > after.business_ckb
        {
            return invalid();
        }
        Ok(leaving)
    }

    pub fn verify_signatures(&self, tx_hash: &[u8; 32]) -> Result<()> {
        for (role, signatures) in [
            (FactorySuccessionRole::Retirement, &self.retiring),
            (FactorySuccessionRole::Recovery, &self.recovering),
        ] {
            verify_factory_signatures_for_digest(
                &factory_succession_digest(role, tx_hash, self.terms),
                signatures,
            )?;
        }
        Ok(())
    }
}

// The complete snapshot is already bounded by the roster. Reuse the sparse
// tree primitives that verify ordinary localized rights proofs.
fn succession_rights_root(raw: &[u8]) -> Result<[u8; 32]> {
    let mut leaves = alloc::vec::Vec::with_capacity(raw.len() / FACTORY_RIGHT_LEN);
    for record in raw.chunks_exact(FACTORY_RIGHT_LEN) {
        let right = FactoryRight::parse(record)?;
        leaves.push((factory_right_key(&right), factory_right_leaf_hash(&right)));
    }
    leaves.sort_unstable_by_key(|leaf| leaf.0);
    if leaves.windows(2).any(|pair| pair[0].0 == pair[1].0) {
        return invalid();
    }
    Ok(subtree(&leaves, 0))
}

fn subtree(entries: &[([u8; 32], [u8; 32])], depth: usize) -> [u8; 32] {
    const DEPTH: usize = crate::FACTORY_SPARSE_MERKLE_DEPTH;
    if entries.is_empty() {
        return factory_sparse_empty_hashes()[DEPTH - depth];
    }
    if depth == DEPTH {
        return entries[0].1;
    }
    let split = entries.partition_point(|entry| !factory_key_bit(&entry.0, depth));
    let left = subtree(&entries[..split], depth + 1);
    let right = subtree(&entries[split..], depth + 1);
    factory_right_node_hash(depth, &left, &right)
}
