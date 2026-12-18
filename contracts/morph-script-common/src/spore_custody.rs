//! Bounded, cumulative wear evidence for a bilateral Spore/RNA candidate.

use crate::multi_asset::{
    MultiAssetVaultArgs, multi_asset_occupied_capacity, require_immutable_authority_script,
};
use crate::spore_rna::{
    INITIAL_DURABILITY, RNA_POLICY_LEN, Result, RnaArgs, RnaError, RnaPolicy, SECP256K1_BLAKE160,
    SporePairTag,
};
use crate::{blake2b256, read_u16, read_u64};

pub const SPORE_WEAR_TRACE_DOMAIN: &[u8] = b"morph/spore-wear-trace/v1";
pub const MAX_WEAR_ACTIONS: usize = 16;
pub const SPORE_PAIR_CUSTODY_LEN: usize = 216;
pub const SPORE_CUSTODY_CONTENT_DOMAIN: &[u8] = b"morph/spore-custody-content/v1";
const PAIR_MAGIC: &[u8; 8] = b"MORPHIP!";
const CANDIDATE_PREFIX_LEN: usize = 16;
const HEADER_LEN: usize = 4;
const ACTION_LEN: usize = 3;

pub const CHANNEL_RNA_POLICY_LEN: usize = RNA_POLICY_LEN + 3 * 32;
pub const IMMUTABLE_DEP_LOCK_PREIMAGE: &[u8] = b"morph spore immutable deployment lock v1";
const DEPLOYMENT_DOMAIN: &[u8] = b"morph/spore-reviewed-deployment/v1";

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct ChannelRnaPolicy {
    pub native: RnaPolicy,
    pub state_type_elf: [u8; 32],
    pub state_lock_elf: [u8; 32],
    pub vault_lock_elf: [u8; 32],
}

impl ChannelRnaPolicy {
    pub fn parse(raw: &[u8]) -> Result<Self> {
        if raw.len() != CHANNEL_RNA_POLICY_LEN {
            return Err(RnaError::Encoding);
        }
        let mut hashes = [[0; 32]; 3];
        for (output, field) in hashes
            .iter_mut()
            .zip(raw[RNA_POLICY_LEN..].chunks_exact(32))
        {
            output.copy_from_slice(field);
            if *output == [0; 32] {
                return Err(RnaError::Deployment);
            }
        }
        let [state_type_elf, state_lock_elf, vault_lock_elf] = hashes;
        if state_type_elf == state_lock_elf
            || state_type_elf == vault_lock_elf
            || state_lock_elf == vault_lock_elf
        {
            return Err(RnaError::Deployment);
        }
        Ok(Self {
            native: RnaPolicy::parse(&raw[..RNA_POLICY_LEN])?,
            state_type_elf,
            state_lock_elf,
            vault_lock_elf,
        })
    }

    pub fn encode(self) -> Result<[u8; CHANNEL_RNA_POLICY_LEN]> {
        let mut raw = [0; CHANNEL_RNA_POLICY_LEN];
        raw[..RNA_POLICY_LEN].copy_from_slice(&self.native.encode()?);
        for (slot, value) in raw[RNA_POLICY_LEN..].chunks_exact_mut(32).zip([
            self.state_type_elf,
            self.state_lock_elf,
            self.vault_lock_elf,
        ]) {
            slot.copy_from_slice(&value);
        }
        Self::parse(&raw)?;
        Ok(raw)
    }

    pub fn deployment_commitment(&self, rna_elf: &[u8; 32]) -> Result<[u8; 32]> {
        if *rna_elf == [0; 32] {
            return Err(RnaError::Deployment);
        }
        Ok(blake2b256(&[
            DEPLOYMENT_DOMAIN,
            &self.native.encode()?,
            rna_elf,
        ]))
    }
}

/// A static manifest entry. OutPoints are bound separately after the raw
/// funding transaction has been built.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct SporeCustodyPair {
    pub spore_type: [u8; 32],
    pub spore_data: [u8; 32],
    pub rna_type: [u8; 32],
    pub opening_checkpoint: [u8; 32],
    pub policy: [u8; 32],
    pub vault_lock: [u8; 32],
    pub spore_capacity: u64,
    pub rna_capacity: u64,
}

/// A resolved transaction cell. Runtime callers must obtain these values from
/// the actual CKB cell and authenticate its provenance and position.
pub struct ResolvedPairCell<'a> {
    pub type_hash: [u8; 32],
    pub lock_hash: [u8; 32],
    pub capacity: u64,
    pub data: &'a [u8],
}

impl SporeCustodyPair {
    pub fn parse(raw: &[u8]) -> Result<Self> {
        if raw.len() != SPORE_PAIR_CUSTODY_LEN || &raw[..8] != PAIR_MAGIC {
            return Err(RnaError::Encoding);
        }
        let mut fields = [[0; 32]; 6];
        for (field, bytes) in fields.iter_mut().zip(raw[8..200].chunks_exact(32)) {
            field.copy_from_slice(bytes);
            if *field == [0; 32] {
                return Err(RnaError::Encoding);
            }
        }
        let [
            spore_type,
            spore_data,
            rna_type,
            opening_checkpoint,
            policy,
            vault_lock,
        ] = fields;
        let spore_capacity = read_u64(raw, 200);
        let rna_capacity = read_u64(raw, 208);
        if spore_type == rna_type
            || spore_capacity == 0
            || rna_capacity == 0
            || spore_capacity.checked_add(rna_capacity).is_none()
        {
            return Err(RnaError::Pair);
        }
        Ok(Self {
            spore_type,
            spore_data,
            rna_type,
            opening_checkpoint,
            policy,
            vault_lock,
            spore_capacity,
            rna_capacity,
        })
    }

    pub fn encode(self) -> Result<[u8; SPORE_PAIR_CUSTODY_LEN]> {
        let mut raw = [0; SPORE_PAIR_CUSTODY_LEN];
        raw[..8].copy_from_slice(PAIR_MAGIC);
        for (slot, field) in raw[8..200].chunks_exact_mut(32).zip([
            self.spore_type,
            self.spore_data,
            self.rna_type,
            self.opening_checkpoint,
            self.policy,
            self.vault_lock,
        ]) {
            slot.copy_from_slice(&field);
        }
        raw[200..208].copy_from_slice(&self.spore_capacity.to_le_bytes());
        raw[208..].copy_from_slice(&self.rna_capacity.to_le_bytes());
        Self::parse(&raw)?;
        Ok(raw)
    }
    fn verify_cells(
        &self,
        [native, rna]: &[ResolvedPairCell<'_>; 2],
        lock: &[u8; 32],
    ) -> Result<SporeCheckpoint> {
        if native.type_hash != self.spore_type
            || rna.type_hash != self.rna_type
            || native.lock_hash != *lock
            || rna.lock_hash != *lock
            || native.capacity != self.spore_capacity
            || rna.capacity != self.rna_capacity
            || blake2b256(&[native.data]) != self.spore_data
            || SporePairTag::parse(native.data)?.policy != self.policy
        {
            return Err(RnaError::Pair);
        }
        SporeCheckpoint::parse(rna.data)
    }

    pub fn verify_frozen(
        &self,
        cells: &[ResolvedPairCell<'_>; 2],
        state_type: [u8; 32],
    ) -> Result<SporeCheckpoint> {
        let checkpoint = self.verify_cells(cells, &self.vault_lock)?;
        if checkpoint.channel_state_type != Some(state_type)
            || blake2b256(&[cells[1].data]) != self.opening_checkpoint
        {
            return Err(RnaError::Pair);
        }
        Ok(checkpoint)
    }

    /// Check the physical pair against the authentic funding output. The
    /// caller verifies owner locks and exact root funding authorization.
    pub fn verify_admission(
        &self,
        inputs: &[ResolvedPairCell<'_>; 2],
        outputs: &[ResolvedPairCell<'_>; 2],
        wallet_lock: &[u8; 32],
        state_type: [u8; 32],
    ) -> Result<SporeCheckpoint> {
        let old = self.verify_cells(inputs, wallet_lock)?;
        let new = self.verify_cells(outputs, &self.vault_lock)?;
        if old.enter_channel(state_type)? != new
            || blake2b256(&[outputs[1].data]) != self.opening_checkpoint
        {
            return Err(RnaError::Transition);
        }
        Ok(new)
    }

    /// Validate one admission and both possible wallet destinations. The
    /// caller checks that these Scripts are the actual contents of the
    /// transaction or the canonical Script dictionary.
    pub fn verify_geometry(
        &self,
        vault: &[u8],
        native_type: &[u8],
        native_data: &[u8],
        rna_type: &[u8],
        wallet: [&[u8]; 2],
    ) -> Result<()> {
        if blake2b256(&[native_data]) != self.spore_data
            || SporePairTag::parse(native_data)?.policy != self.policy
            || blake2b256(&[vault]) != self.vault_lock
            || blake2b256(&[native_type]) != self.spore_type
            || blake2b256(&[rna_type]) != self.rna_type
            || wallet[0] == wallet[1]
        {
            return Err(RnaError::Pair);
        }
        if native_type.len() != 85
            || native_type[48] != 1
            || rna_type.len() != 117
            || rna_type[48] != 2
        {
            return Err(RnaError::Deployment);
        }
        let rna_args = RnaArgs::parse(&rna_type[53..])?;
        if rna_args.spore_identity != self.spore_type || rna_args.policy != self.policy {
            return Err(RnaError::Pair);
        }
        require_immutable_authority_script(vault).map_err(|_| RnaError::Deployment)?;
        MultiAssetVaultArgs::parse(vault.get(53..).ok_or(RnaError::Pair)?)
            .map_err(|_| RnaError::Pair)?;
        for lock in wallet {
            if lock.len() != 73 || lock[16..48] != SECP256K1_BLAKE160 || lock[48] != 1 {
                return Err(RnaError::Owner);
            }
        }
        for lock in [vault, wallet[0], wallet[1]] {
            let native =
                multi_asset_occupied_capacity(lock, Some(native_type), native_data.len() as u64)
                    .map_err(|_| RnaError::Pair)?;
            let rna =
                multi_asset_occupied_capacity(lock, Some(rna_type), SPORE_CHECKPOINT_LEN as u64)
                    .map_err(|_| RnaError::Pair)?;
            if native > self.spore_capacity || rna > self.rna_capacity {
                return Err(RnaError::Pair);
            }
        }
        Ok(())
    }
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct GameCheckpoint {
    pub revision: u64,
    pub durability: u16,
}

impl GameCheckpoint {
    fn validate(self) -> Result<()> {
        let consumed = INITIAL_DURABILITY
            .checked_sub(self.durability)
            .ok_or(RnaError::Transition)?;
        if self.revision > u64::from(consumed) || (self.revision == 0 && consumed != 0) {
            return Err(RnaError::Transition);
        }
        Ok(())
    }
}

/// These two commitments are taken from the authenticated funding context and
/// its frozen opening checkpoint. Neither depends on the candidate being signed.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct WearOrigin {
    pub funding_context: [u8; 32],
    pub opening_checkpoint: [u8; 32],
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct WearHead {
    pub actions: u8,
    pub commitment: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WearTrace<'a> {
    actions: &'a [u8],
}

impl<'a> WearTrace<'a> {
    /// Version, action count, two reserved zero bytes, then rows containing
    /// a participant index and a positive little-endian u16 wear amount.
    pub fn parse(raw: &'a [u8]) -> Result<Self> {
        if raw.len() < HEADER_LEN || raw[0] != 1 || raw[2..4] != [0; 2] {
            return Err(RnaError::Encoding);
        }
        let count = usize::from(raw[1]);
        let actions = &raw[HEADER_LEN..];
        if count > MAX_WEAR_ACTIONS || actions.len() != count * ACTION_LEN {
            return Err(RnaError::Encoding);
        }
        for action in actions.chunks_exact(ACTION_LEN) {
            if action[0] > 1 || read_u16(action, 1) == 0 {
                return Err(RnaError::Transition);
            }
        }
        Ok(Self { actions })
    }

    fn prefix_head(&self, origin: &WearOrigin, count: u8) -> Result<WearHead> {
        let length = usize::from(count) * ACTION_LEN;
        let prefix = self.actions.get(..length).ok_or(RnaError::Transition)?;
        if origin.funding_context == [0; 32] || origin.opening_checkpoint == [0; 32] {
            return Err(RnaError::Pair);
        }
        Ok(WearHead {
            actions: count,
            commitment: blake2b256(&[
                SPORE_WEAR_TRACE_DOMAIN,
                &origin.funding_context,
                &origin.opening_checkpoint,
                &[count],
                prefix,
            ]),
        })
    }

    pub fn head(&self, origin: &WearOrigin) -> Result<WearHead> {
        self.prefix_head(origin, (self.actions.len() / ACTION_LEN) as u8)
    }

    /// Application and history checks for a selected candidate. The caller
    /// verifies the channel signatures and the physical settlement separately.
    pub fn verify_candidate(
        &self,
        origin: &WearOrigin,
        opening: GameCheckpoint,
        previous: WearHead,
        selected: GameCheckpoint,
    ) -> Result<WearHead> {
        opening.validate()?;
        if self.prefix_head(origin, previous.actions)? != previous {
            return Err(RnaError::Transition);
        }
        let head = self.head(origin)?;
        let durability = self.actions.chunks_exact(ACTION_LEN).try_fold(
            opening.durability,
            |remaining, action| {
                remaining
                    .checked_sub(read_u16(action, 1))
                    .ok_or(RnaError::Transition)
            },
        )?;
        let revision = opening
            .revision
            .checked_add(u64::from(head.actions))
            .ok_or(RnaError::Transition)?;
        if (selected.revision, selected.durability) != (revision, durability) {
            return Err(RnaError::Transition);
        }
        Ok(head)
    }
}

/// A candidate trailer inside the signed settlement descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SporeCandidate<'a> {
    pub beneficiary: u8,
    pub selected: GameCheckpoint,
    trace: WearTrace<'a>,
}

impl<'a> SporeCandidate<'a> {
    pub fn parse(raw: &'a [u8]) -> Result<Self> {
        if raw.len() < CANDIDATE_PREFIX_LEN
            || raw[0] != 1
            || raw[1] > 1
            || raw[2..4] != [0; 2]
            || raw[14..16] != [0; 2]
        {
            return Err(RnaError::Encoding);
        }
        let selected = GameCheckpoint {
            revision: read_u64(raw, 4),
            durability: read_u16(raw, 12),
        };
        selected.validate()?;
        Ok(Self {
            beneficiary: raw[1],
            selected,
            trace: WearTrace::parse(&raw[CANDIDATE_PREFIX_LEN..])?,
        })
    }

    /// Build the complete candidate from the frozen checkpoint. Recompute
    /// counters from the trace so callers cannot choose their own revision.
    pub fn build(
        opening: GameCheckpoint,
        beneficiary: u8,
        actions: &[(u8, u16)],
    ) -> Result<alloc::vec::Vec<u8>> {
        opening.validate()?;
        if actions.len() > MAX_WEAR_ACTIONS {
            return Err(RnaError::Shape);
        }
        let revision = opening
            .revision
            .checked_add(actions.len() as u64)
            .ok_or(RnaError::Transition)?;
        let mut remaining = opening.durability;
        let mut data = alloc::vec![1, beneficiary, 0, 0];
        data.extend_from_slice(&revision.to_le_bytes());
        data.extend_from_slice(&[0, 0, 0, 0, 1, actions.len() as u8, 0, 0]);
        for &(participant, cost) in actions {
            remaining = remaining.checked_sub(cost).ok_or(RnaError::Transition)?;
            data.push(participant);
            data.extend_from_slice(&cost.to_le_bytes());
        }
        data[12..14].copy_from_slice(&remaining.to_le_bytes());
        SporeCandidate::parse(&data)?;
        Ok(data)
    }

    pub fn is_initial(&self) -> bool {
        self.trace.actions.is_empty()
    }

    #[cfg(not(target_arch = "riscv64"))]
    pub fn wear_actions(&self) -> impl Iterator<Item = (u8, u16)> + '_ {
        self.trace
            .actions
            .chunks_exact(ACTION_LEN)
            .map(|action| (action[0], read_u16(action, 1)))
    }

    /// The caller authenticates both State descriptors before supplying the
    /// predecessor. Both traces are evaluated in the pair's funding context.
    pub fn verify(
        &self,
        pair: &SporeCustodyPair,
        context: [u8; 32],
        opening: GameCheckpoint,
        previous: Option<&SporeCandidate<'_>>,
    ) -> Result<WearHead> {
        let origin = WearOrigin {
            funding_context: context,
            opening_checkpoint: pair.opening_checkpoint,
        };
        let before = match previous {
            Some(candidate) => candidate.trace.head(&origin)?,
            None => self.trace.prefix_head(&origin, 0)?,
        };
        self.trace
            .verify_candidate(&origin, opening, before, self.selected)
    }
}

pub const SPORE_CHECKPOINT_LEN: usize = 96;
const SETTLEMENT_DOMAIN: &[u8] = b"morph/spore-settlement/v1";

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct SporeCheckpoint {
    pub sequence: u64,
    pub game: GameCheckpoint,
    pub custody_epoch: u64,
    pub channel_state_type: Option<[u8; 32]>,
    pub last_settlement: [u8; 32],
}

impl SporeCheckpoint {
    pub const INITIAL: Self = Self {
        sequence: 0,
        game: GameCheckpoint {
            revision: 0,
            durability: INITIAL_DURABILITY,
        },
        custody_epoch: 0,
        channel_state_type: None,
        last_settlement: [0; 32],
    };

    pub fn parse(raw: &[u8]) -> Result<Self> {
        if raw.len() != SPORE_CHECKPOINT_LEN
            || read_u16(raw, 0) != 2
            || raw[2] > 1
            || raw[3] != 0
            || raw[22..24] != [0; 2]
        {
            return Err(RnaError::Encoding);
        }
        let sequence = read_u64(raw, 4);
        let game = GameCheckpoint {
            revision: read_u64(raw, 12),
            durability: read_u16(raw, 20),
        };
        game.validate()?;
        let custody_epoch = read_u64(raw, 24);
        let mut state_type = [0; 32];
        state_type.copy_from_slice(&raw[32..64]);
        let mut last_settlement = [0; 32];
        last_settlement.copy_from_slice(&raw[64..96]);
        let in_channel = raw[2] == 1;
        if custody_epoch > sequence
            || (custody_epoch % 2 == 1) != in_channel
            || (state_type != [0; 32]) != in_channel
            || (last_settlement != [0; 32]) != (custody_epoch >= 2)
        {
            return Err(RnaError::Transition);
        }
        Ok(Self {
            sequence,
            game,
            custody_epoch,
            channel_state_type: in_channel.then_some(state_type),
            last_settlement,
        })
    }

    pub fn encode(self) -> Result<[u8; SPORE_CHECKPOINT_LEN]> {
        let mut raw = [0; SPORE_CHECKPOINT_LEN];
        raw[0] = 2;
        raw[2] = u8::from(self.channel_state_type.is_some());
        raw[4..12].copy_from_slice(&self.sequence.to_le_bytes());
        raw[12..20].copy_from_slice(&self.game.revision.to_le_bytes());
        raw[20..22].copy_from_slice(&self.game.durability.to_le_bytes());
        raw[24..32].copy_from_slice(&self.custody_epoch.to_le_bytes());
        if let Some(hash) = self.channel_state_type {
            raw[32..64].copy_from_slice(&hash);
        }
        raw[64..96].copy_from_slice(&self.last_settlement);
        Self::parse(&raw)?;
        Ok(raw)
    }

    pub fn enter_channel(self, state_type: [u8; 32]) -> Result<Self> {
        if self.channel_state_type.is_some() || state_type == [0; 32] {
            return Err(RnaError::Owner);
        }
        self.sequence.checked_add(2).ok_or(RnaError::Transition)?;
        self.custody_epoch
            .checked_add(2)
            .ok_or(RnaError::Transition)?;
        self.encode()?;
        let next = Self {
            sequence: self.sequence.checked_add(1).ok_or(RnaError::Transition)?,
            custody_epoch: self
                .custody_epoch
                .checked_add(1)
                .ok_or(RnaError::Transition)?,
            channel_state_type: Some(state_type),
            ..self
        };
        Ok(next)
    }
}

/// Authenticated input data from the existing StateType settlement path.
pub struct SporeSettlementContext {
    pub funding_context: [u8; 32],
    pub state_type: [u8; 32],
    pub state_outpoint: [u8; 36],
    pub descriptor_commitment: [u8; 32],
}

impl SporeCandidate<'_> {
    /// Check the atomic pair exit, including the selected participant's Lock.
    /// Run alongside complete ordered OutPoint and StateType authorization.
    pub fn verify_exit(
        &self,
        pair: &SporeCustodyPair,
        inputs: &[ResolvedPairCell<'_>; 2],
        outputs: &[ResolvedPairCell<'_>; 2],
        wallet_locks: &[[u8; 32]; 2],
        context: &SporeSettlementContext,
    ) -> Result<()> {
        let opening = pair.verify_cells(inputs, &pair.vault_lock)?;
        let payout_lock = wallet_locks
            .get(usize::from(self.beneficiary))
            .ok_or(RnaError::Owner)?;
        let payout = pair.verify_cells(outputs, payout_lock)?;
        if self.settle(pair, opening, context)? != payout {
            return Err(RnaError::Transition);
        }
        Ok(())
    }

    /// Derive the successor checkpoint from the exact frozen input and an
    /// already authenticated State descriptor. Neither the final transaction
    /// hash nor its outputs' OutPoints enter the settlement reference.
    pub fn settle(
        &self,
        pair: &SporeCustodyPair,
        opening: SporeCheckpoint,
        context: &SporeSettlementContext,
    ) -> Result<SporeCheckpoint> {
        if opening.channel_state_type != Some(context.state_type)
            || context.state_outpoint[..32] == [0; 32]
            || context.descriptor_commitment == [0; 32]
            || blake2b256(&[&opening.encode()?]) != pair.opening_checkpoint
        {
            return Err(RnaError::Pair);
        }
        self.verify(pair, context.funding_context, opening.game, None)?;
        Ok(SporeCheckpoint {
            sequence: opening
                .sequence
                .checked_add(1)
                .ok_or(RnaError::Transition)?,
            game: self.selected,
            custody_epoch: opening
                .custody_epoch
                .checked_add(1)
                .ok_or(RnaError::Transition)?,
            channel_state_type: None,
            last_settlement: blake2b256(&[
                SETTLEMENT_DOMAIN,
                &context.funding_context,
                &context.state_type,
                &context.state_outpoint,
                &context.descriptor_commitment,
                &pair.opening_checkpoint,
                &[self.beneficiary],
            ]),
        })
    }
}
