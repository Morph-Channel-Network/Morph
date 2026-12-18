//! Asset-only bilateral development profile. The state is identified by a
//! standard CKB Type ID. The two assets remain frozen during challenges.
//! No fungible allocation or ordinary channel header is accepted here.
use crate::{
    blake2b256 as hash, read_u64,
    spore_custody::{SporeCandidate, SporeCheckpoint, SporeCustodyPair},
    spore_rna::{Result, RnaError, SECP256K1_BLAKE160},
};
use k256::ecdsa::{Signature, VerifyingKey, signature::hazmat::PrehashVerifier};

pub const CONFIG: usize = 450;
pub const CHALLENGE_BLOCKS: u64 = 24;
pub const CARRIER: u64 = 800 * 100_000_000;
pub const PUBLISH: u8 = 1;
pub const COOPERATE: u8 = 2;
pub const FINALISE: u8 = 3;
pub const MAGIC: &[u8; 8] = b"MORPHSP1";
pub const TYPE_ID: [u8; 32] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 84, 89, 80, 69, 95,
    73, 68,
];

pub struct Channel<'a> {
    pub raw: &'a [u8],
    pub state: [u8; 32],
    pub keys: [[u8; 33]; 2],
    pub owners: [[u8; 32]; 2],
    pub pair: SporeCustodyPair,
    pub opening: SporeCheckpoint,
}

/// Hash of the standard secp256k1-blake160 wallet Script.
pub fn owner(key: &[u8; 33]) -> [u8; 32] {
    let args = hash(&[key]);
    hash(&[
        &[73, 0, 0, 0, 16, 0, 0, 0, 48, 0, 0, 0, 49, 0, 0, 0],
        &SECP256K1_BLAKE160,
        &[1, 20, 0, 0, 0],
        &args[..20],
    ])
}

impl<'a> Channel<'a> {
    pub fn parse(raw: &'a [u8]) -> Result<Self> {
        if raw.len() != CONFIG
            || raw.get(..8) != Some(MAGIC.as_slice())
            || raw[8..40] == [0; 32]
            || raw[40..72] == [0; 32]
        {
            return Err(RnaError::Encoding);
        }
        let state = raw[40..72].try_into().map_err(|_| RnaError::Encoding)?;
        let mut keys = [[0; 33]; 2];
        for (k, bytes) in keys.iter_mut().zip(raw[72..138].chunks_exact(33)) {
            k.copy_from_slice(bytes);
            VerifyingKey::from_sec1_bytes(k).map_err(|_| RnaError::Owner)?;
        }
        let owners = keys.each_ref().map(owner);
        if owners[0] == owners[1] {
            return Err(RnaError::Owner);
        }
        let pair = SporeCustodyPair::parse(&raw[138..354])?;
        let opening = SporeCheckpoint::parse(&raw[354..])?;
        if opening.channel_state_type != Some(state)
            || hash(&[&raw[354..]]) != pair.opening_checkpoint
        {
            return Err(RnaError::Pair);
        }
        Ok(Self {
            raw,
            state,
            keys,
            owners,
            pair,
            opening,
        })
    }

    pub fn funding(&self) -> [u8; 32] {
        hash(&[b"morph/spore-only/funding/1", self.raw])
    }

    /// A close endorsement is scoped to the current live State OutPoint.
    /// Publication signatures can never immediately retire the Vault.
    pub fn digest(&self, body: &[u8], retire: Option<&[u8; 36]>) -> [u8; 32] {
        match retire {
            Some(outpoint) => hash(&[b"morph/spore-only/close/1", &self.funding(), outpoint, body]),
            None => hash(&[b"morph/spore-only/update/1", &self.funding(), body]),
        }
    }

    pub fn authorise(
        &self,
        body: &[u8],
        retire: Option<&[u8; 36]>,
        signatures: &[u8],
    ) -> Result<()> {
        if signatures.len() != 128 {
            return Err(RnaError::Encoding);
        }
        let digest = self.digest(body, retire);
        for (pubkey, sig) in self.keys.iter().zip(signatures.chunks_exact(64)) {
            let key = VerifyingKey::from_sec1_bytes(pubkey).map_err(|_| RnaError::Owner)?;
            let signature = Signature::from_slice(sig).map_err(|_| RnaError::Owner)?;
            key.verify_prehash(&digest, &signature)
                .map_err(|_| RnaError::Owner)?;
        }
        Ok(())
    }

    /// Sequence, commitment to the application journal and a complete
    /// candidate including all work from this opening.
    pub fn candidate<'b>(&self, body: &'b [u8], prior: &[u8]) -> Result<SporeCandidate<'b>> {
        if body.len() < 40 || read_u64(body, 0) == 0 || body[8..40] == [0; 32] {
            return Err(RnaError::Encoding);
        }
        let old = if prior.is_empty() {
            None
        } else {
            if prior.len() < 40 || read_u64(prior, 0) >= read_u64(body, 0) {
                return Err(RnaError::Transition);
            }
            Some(SporeCandidate::parse(&prior[40..])?)
        };
        let candidate = SporeCandidate::parse(&body[40..])?;
        candidate.verify(&self.pair, self.funding(), self.opening.game, old.as_ref())?;
        Ok(candidate)
    }
}
