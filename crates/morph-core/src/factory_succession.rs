//! Exact Factory departure construction and signature validation.
use ckb_types::{
    bytes::Bytes,
    core::{Capacity, TransactionBuilder, TransactionView},
    packed,
    prelude::*,
};
use morph_script_common::{FactorySignatureWitness, factory_multi_asset as wire};

use crate::{
    Bytes32, FactoryBackendError, FactoryBackendResult, FactoryCustody, FactoryParticipantKey,
    FactoryParticipantSignature, FactoryRight, FactoryRightKind, MultiAssetManifest,
    MultiAssetOutPoint, VaultAsset, blake2b256, encode_factory_all_participant_signatures,
    encode_factory_multi_asset_state_witness, factory_membership_commitment,
    factory_right_sparse_root, multi_asset_outpoint_commitment, validate_dispute_claim_backing,
};

pub struct FactorySuccessionFee {
    pub outpoint: MultiAssetOutPoint,
    pub capacity: u64,
    pub lock: packed::Script,
    pub fee: u64,
}

pub struct FactorySuccessionRequest<'a> {
    pub source: &'a FactoryCustody,
    pub members: &'a [FactoryParticipantKey],
    pub rights: &'a [FactoryRight],
    pub departing: Bytes32,
    pub payout: Option<packed::Script>,
    pub fee: FactorySuccessionFee,
    pub cell_deps: Vec<packed::CellDep>,
}

pub struct FactorySuccessionPlan {
    source_header: Vec<u8>,
    terms: Vec<u8>,
    transaction: TransactionView,
    survivors: Vec<FactoryParticipantKey>,
    survivor_rights: Vec<FactoryRight>,
    successor_manifest: MultiAssetManifest,
}

fn outpoint(value: &MultiAssetOutPoint) -> packed::OutPoint {
    packed::OutPoint::new(value.tx_hash.pack(), value.index)
}

fn custody_error<T>(_: T) -> FactoryBackendError {
    FactoryBackendError::InvalidCustody
}

fn output_amount(
    lock: packed::Script,
    amount: u64,
) -> FactoryBackendResult<(packed::CellOutput, u64)> {
    let output = packed::CellOutput::new_builder().lock(lock).build();
    let occupied = output
        .occupied_capacity(Capacity::zero())
        .map_err(custody_error)?
        .as_u64();
    let capacity = occupied
        .checked_add(amount)
        .ok_or(FactoryBackendError::InvalidCustody)?;
    Ok((output.as_builder().capacity(capacity).build(), occupied))
}

impl FactorySuccessionRequest<'_> {
    pub fn prepare(self) -> FactoryBackendResult<FactorySuccessionPlan> {
        let source = self.source;
        source.validate()?;
        let old = source.state()?;
        let delay = source
            .challenge_since()?
            .ok_or(FactoryBackendError::WrongContext)?;
        if old.phase() != wire::FactoryPhase::Selected
            || self.members.len() < 3
            || self.members.len() != self.rights.len()
            || source.manifest.vaults.len() != 1
            || source.manifest.vaults[0].asset != VaultAsset::Ckb
            || self.fee.fee == 0
            || self.fee.outpoint == source.state_out_point
            || source.vault_outpoints.contains(&self.fee.outpoint)
            || self.cell_deps.len() > 64
        {
            return Err(FactoryBackendError::WrongContext);
        }
        if old.participants_commitment() != factory_membership_commitment(self.members)?
            || old.state_root()
                != factory_right_sparse_root(self.rights)
                    .map_err(|_| FactoryBackendError::InvalidRights)?
        {
            return Err(FactoryBackendError::InvalidRights);
        }
        for (member, right) in self.members.iter().zip(self.rights) {
            if member.participant != right.id.participant
                || right.id.asset_type.is_some()
                || right.id.subchannel != [0; 32]
                || right.id.kind != FactoryRightKind::ReserveClaim
            {
                return Err(FactoryBackendError::InvalidRights);
            }
        }
        validate_dispute_claim_backing(&source.manifest, self.rights)?;
        let departing = self
            .members
            .iter()
            .position(|member| member.participant == self.departing)
            .ok_or(FactoryBackendError::InvalidMembers)?;
        let claim = u64::try_from(self.rights[departing].quantity)
            .map_err(|_| FactoryBackendError::InvalidRights)?;
        let mut survivors = self.members.to_vec();
        survivors.remove(departing);
        let mut survivor_rights = self.rights.to_vec();
        survivor_rights.remove(departing);

        let first = packed::CellInput::new(outpoint(&source.state_out_point), 0);
        let factory_id = blake2b256(&[first.as_slice(), &0u64.to_le_bytes()].concat());
        let ty = packed::Script::from_slice(&source.state_type)
            .map_err(custody_error)?
            .as_builder()
            .args(wire::encode_factory_dispute_type_args(&factory_id, delay)?.to_vec())
            .build();
        let type_hash = ty.calc_script_hash();
        let old_lock = packed::Script::from_slice(&source.state_lock).map_err(custody_error)?;
        let state_lock = old_lock
            .clone()
            .as_builder()
            .args(type_hash.as_slice().to_vec())
            .build();
        let old_vault = packed::Script::from_slice(&source.vault_lock).map_err(custody_error)?;
        let vault_lock = old_vault
            .clone()
            .as_builder()
            .args([factory_id.as_slice(), type_hash.as_slice()].concat())
            .build();
        if [&old_lock, &old_vault].iter().any(|protected| {
            let is_protected = |lock: &packed::Script| {
                lock.code_hash() == protected.code_hash()
                    && lock.hash_type() == protected.hash_type()
            };
            is_protected(&self.fee.lock) || self.payout.as_ref().is_some_and(is_protected)
        }) {
            return Err(FactoryBackendError::InvalidCustody);
        }
        let mut manifest = source.manifest.clone();
        manifest.vaults[0].lock_hash = vault_lock.calc_script_hash().unpack();
        manifest.vaults[0].value.business_ckb -= claim;
        let mut header = old.fields();
        header.factory_id = factory_id;
        header.participants_commitment = factory_membership_commitment(&survivors)?;
        header.state_root = factory_right_sparse_root(&survivor_rights)
            .map_err(|_| FactoryBackendError::InvalidRights)?;
        header.non_interference_digest = blake2b256(
            &[
                b"CKB_MORPH_FACTORY_INITIAL_ALLOCATION_V1".as_slice(),
                &factory_id,
                &header.state_root,
                &header.participants_commitment,
            ]
            .concat(),
        );
        header.content_root = manifest.commitment()?;
        header.outpoint_root = [0; 32];
        header.update_number = 0;
        header.phase = wire::FactoryPhase::Open;
        let target = header.encode()?;

        let mut tx = TransactionBuilder::default()
            .set_cell_deps(self.cell_deps)
            .input(first)
            .input(packed::CellInput::new(
                outpoint(&source.vault_outpoints[0]),
                0,
            ))
            .input(packed::CellInput::new(outpoint(&self.fee.outpoint), 0))
            .output(
                packed::CellOutput::new_builder()
                    .capacity(source.state_carrier_capacity)
                    .lock(state_lock)
                    .type_(Some(ty).pack())
                    .build(),
            )
            .output_data(Bytes::from(target.to_vec()).pack())
            .output(
                packed::CellOutput::new_builder()
                    .capacity(manifest.vaults[0].value.capacity()?)
                    .lock(vault_lock)
                    .build(),
            )
            .output_data(Bytes::new().pack());
        let occupied = match (claim, self.payout) {
            (0, None) => 0,
            (0, Some(_)) | (_, None) => return Err(FactoryBackendError::InvalidCustody),
            (_, Some(lock)) => {
                let (payout, occupied) = output_amount(lock, claim)?;
                tx = tx.output(payout).output_data(Bytes::new().pack());
                occupied
            }
        };
        let change = self
            .fee
            .capacity
            .checked_sub(occupied)
            .and_then(|capacity| capacity.checked_sub(self.fee.fee))
            .ok_or(FactoryBackendError::InvalidCustody)?;
        let (minimum, change_floor) = output_amount(self.fee.lock, 0)?;
        if change < change_floor {
            return Err(FactoryBackendError::InvalidCustody);
        }
        let transaction = tx
            .output(minimum.as_builder().capacity(change).build())
            .output_data(Bytes::new().pack())
            .build();
        let mut rights =
            Vec::with_capacity(self.rights.len() * morph_script_common::FACTORY_RIGHT_LEN);
        for right in self.rights {
            crate::factory_multi_asset_reduced::encode_right(&mut rights, right);
        }
        let terms = wire::encode_factory_succession_terms(
            &source.manifest.encode()?,
            &manifest.encode()?,
            &rights,
        )?;
        Ok(FactorySuccessionPlan {
            source_header: source.header.clone(),
            terms,
            transaction,
            survivors,
            survivor_rights,
            successor_manifest: manifest,
        })
    }
}

impl FactorySuccessionPlan {
    pub fn transaction(&self) -> &TransactionView {
        &self.transaction
    }

    pub fn survivors(&self) -> &[FactoryParticipantKey] {
        &self.survivors
    }

    pub fn survivor_rights(&self) -> &[FactoryRight] {
        &self.survivor_rights
    }

    pub fn digest(&self, role: wire::FactorySuccessionRole) -> Bytes32 {
        wire::factory_succession_digest(role, &self.transaction.hash().unpack(), &self.terms)
    }

    pub fn verify_recovery(
        &self,
        signatures: &[FactoryParticipantSignature],
    ) -> FactoryBackendResult<()> {
        let encoded = encode_factory_all_participant_signatures(signatures)?;
        let witness = FactorySignatureWitness::parse(&encoded)?;
        if witness.participants_commitment() != factory_membership_commitment(&self.survivors)? {
            return Err(FactoryBackendError::InvalidMembers);
        }
        wire::verify_factory_succession_recovery(
            &self.transaction.hash().unpack(),
            &self.terms,
            &witness,
        )?;
        Ok(())
    }

    pub fn authorize(
        &self,
        retirement: &[FactoryParticipantSignature],
        recovery: &[FactoryParticipantSignature],
    ) -> FactoryBackendResult<TransactionView> {
        let mut frame = self.terms.clone();
        frame.extend(encode_factory_all_participant_signatures(retirement)?);
        frame.extend(encode_factory_all_participant_signatures(recovery)?);
        let evidence = wire::FactorySuccessionWitness::parse(&frame)?;
        let after = self
            .transaction
            .outputs_data()
            .get(0)
            .ok_or(FactoryBackendError::InvalidCustody)?
            .raw_data();
        evidence.validate_allocations(
            &wire::FactoryMultiAssetStateHeader::parse(&self.source_header)?,
            &wire::FactoryMultiAssetStateHeader::parse(&after)?,
        )?;
        evidence.verify_signatures(&self.transaction.hash().unpack())?;
        let witness = packed::WitnessArgs::new_builder()
            .output_type(Some(Bytes::from(frame)).pack())
            .build();
        Ok(self
            .transaction
            .as_advanced_builder()
            .set_witnesses(vec![witness.as_bytes().pack()])
            .build())
    }

    /// Permissionless exact-OutPoint activation witness, available before
    /// retirement signing so each survivor can independently keep recovery.
    pub fn activation(&self) -> FactoryBackendResult<(Vec<u8>, Vec<u8>)> {
        let point = MultiAssetOutPoint {
            tx_hash: self.transaction.hash().unpack(),
            index: 1,
        };
        let target = self
            .transaction
            .outputs_data()
            .get(0)
            .ok_or(FactoryBackendError::InvalidCustody)?
            .raw_data();
        let mut header = wire::FactoryMultiAssetStateHeader::parse(&target)?.fields();
        header.outpoint_root = multi_asset_outpoint_commitment(
            &self.successor_manifest,
            std::slice::from_ref(&point),
        )?;
        let proof = encode_factory_multi_asset_state_witness(
            wire::FACTORY_STATE_WITNESS_ACTIVATE,
            &self.successor_manifest,
            &[point],
            &[],
        )?;
        Ok((header.encode()?.to_vec(), proof))
    }

    /// Derive the complete successor custody for the specified activation.
    /// The caller must verify the activation and exact live Cells on the canonical chain.
    pub fn activated_custody(
        &self,
        state_out_point: MultiAssetOutPoint,
    ) -> FactoryBackendResult<FactoryCustody> {
        let (header, _) = self.activation()?;
        let outputs = self.transaction.outputs();
        let state = outputs.get(0).ok_or(FactoryBackendError::InvalidCustody)?;
        let vault = outputs.get(1).ok_or(FactoryBackendError::InvalidCustody)?;
        let state_type = state
            .type_()
            .to_opt()
            .ok_or(FactoryBackendError::InvalidCustody)?;
        let custody = FactoryCustody {
            header,
            state_out_point,
            manifest: self.successor_manifest.clone(),
            vault_outpoints: vec![MultiAssetOutPoint {
                tx_hash: self.transaction.hash().unpack(),
                index: 1,
            }],
            state_type: state_type.as_slice().to_vec(),
            state_lock: state.lock().as_slice().to_vec(),
            vault_lock: vault.lock().as_slice().to_vec(),
            type_scripts: vec![],
            state_carrier_capacity: state.capacity().unpack(),
        };
        custody.validate()?;
        Ok(custody)
    }
}
