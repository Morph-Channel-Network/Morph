//! Fixed-price bilateral exchange of one to four immutable pair snapshots.
//! Currency belongs to the two funders. Pair capacity never pays a price.
use super::{Hash, Result, RnaError};
use crate::{blake2b256 as hash, read_u64, relative_block_since};
use alloc::vec::Vec;
use k256::ecdsa::{Signature, VerifyingKey, signature::hazmat::PrehashVerifier};

pub const MAX_LOTS: usize = 4;
pub const BODY: usize = 25;
pub const TERMS: usize = 163;
pub const LOT: usize = 41;
pub const MAX_DATA: usize = TERMS + MAX_LOTS * LOT + 1 + BODY;
pub const START: u8 = 0;
pub const PUBLISH: u8 = 1;
pub const CLOSE: u8 = 2;
pub const FINAL: u8 = 3;
pub const STATE: &[u8; 8] = b"RNAMKT01";
pub const VAULT: &[u8; 8] = b"RNAVLT01";
const MAGIC: &[u8; 8] = b"MORPHMX1";
const PAIR: &[u8] = b"morph/rna-market/pair/v1";
const UPDATE: &[u8] = b"morph/rna-market/update/v1";
const RETIRE: &[u8] = b"morph/rna-market/close/v1";

pub fn lock_args(role: &[u8; 8], ty: &Hash) -> [u8; 40] {
    let mut bytes = [0; 40];
    bytes[..8].copy_from_slice(role);
    bytes[8..].copy_from_slice(ty);
    bytes
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AssetCell {
    pub ty: Hash,
    pub data: Hash,
    pub capacity: u64,
}

pub fn commitment(spore: AssetCell, rna: AssetCell) -> Hash {
    hash(&[
        PAIR,
        &spore.ty,
        &spore.data,
        &spore.capacity.to_le_bytes(),
        &rna.ty,
        &rna.data,
        &rna.capacity.to_le_bytes(),
    ])
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Lot {
    pub seller: u8,
    pub price: u64,
    pub pair: Hash,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Terms {
    pub delay: u64,
    pub keys: [[u8; 33]; 2],
    pub owners: [Hash; 2],
    pub funds: [u64; 2],
    pub lots: Vec<Lot>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Allocation {
    pub sequence: u64,
    pub beneficiaries: u8,
    pub balances: [u64; 2],
}

fn number(bytes: &[u8], i: usize) -> [u64; 2] {
    [read_u64(bytes, i), read_u64(bytes, i + 8)]
}

impl Allocation {
    pub fn encode(self) -> [u8; BODY] {
        let mut out = [0; BODY];
        out[..8].copy_from_slice(&self.sequence.to_le_bytes());
        out[8] = self.beneficiaries;
        out[9..17].copy_from_slice(&self.balances[0].to_le_bytes());
        out[17..].copy_from_slice(&self.balances[1].to_le_bytes());
        out
    }

    pub fn parse(raw: &[u8]) -> Result<Self> {
        if raw.len() != BODY {
            return Err(RnaError::Encoding);
        }
        Ok(Self {
            sequence: read_u64(raw, 0),
            beneficiaries: raw[8],
            balances: number(raw, 9),
        })
    }
}

impl Terms {
    pub fn validate(&self) -> Result<()> {
        if self.lots.is_empty()
            || self.lots.len() > MAX_LOTS
            || self.delay == 0
            || relative_block_since(self.delay).is_err()
            || self.owners[0] == self.owners[1]
            || self.keys[0] == self.keys[1]
            || self.owners.contains(&[0; 32])
            || self.funds[0].checked_add(self.funds[1]).is_none()
        {
            return Err(RnaError::Encoding);
        }
        for key in &self.keys {
            VerifyingKey::from_sec1_bytes(key).map_err(|_| RnaError::Owner)?;
        }
        for (i, lot) in self.lots.iter().enumerate() {
            if lot.seller > 1
                || lot.price == 0
                || lot.pair == [0; 32]
                || self.lots[..i].iter().any(|v| v.pair == lot.pair)
            {
                return Err(RnaError::Pair);
            }
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut out = MAGIC.to_vec();
        out.extend_from_slice(&self.delay.to_le_bytes());
        for key in self.keys {
            out.extend_from_slice(&key);
        }
        for owner in self.owners {
            out.extend_from_slice(&owner);
        }
        for amount in self.funds {
            out.extend_from_slice(&amount.to_le_bytes());
        }
        out.push(self.lots.len() as u8);
        for lot in &self.lots {
            out.push(lot.seller);
            out.extend_from_slice(&lot.price.to_le_bytes());
            out.extend_from_slice(&lot.pair);
        }
        Ok(out)
    }

    pub fn parse(raw: &[u8]) -> Result<Self> {
        if raw.len() < TERMS
            || &raw[..8] != MAGIC
            || usize::from(raw[162]) > MAX_LOTS
            || raw.len() != TERMS + usize::from(raw[162]) * LOT
        {
            return Err(RnaError::Encoding);
        }
        let bytes = |s: &[u8]| s.try_into().map_err(|_| RnaError::Encoding);
        let mut lots = Vec::new();
        for row in raw[TERMS..].chunks_exact(LOT) {
            lots.push(Lot {
                seller: row[0],
                price: read_u64(row, 1),
                pair: bytes(&row[9..])?,
            });
        }
        let terms = Self {
            delay: read_u64(raw, 8),
            keys: [
                raw[16..49].try_into().map_err(|_| RnaError::Encoding)?,
                raw[49..82].try_into().map_err(|_| RnaError::Encoding)?,
            ],
            owners: [bytes(&raw[82..114])?, bytes(&raw[114..146])?],
            funds: number(raw, 146),
            lots,
        };
        terms.validate()?;
        Ok(terms)
    }

    pub fn initial(&self) -> Result<Allocation> {
        self.validate()?;
        let mask = self
            .lots
            .iter()
            .enumerate()
            .fold(0, |mask, (i, lot)| mask | (lot.seller << i));
        Ok(Allocation {
            sequence: 0,
            beneficiaries: mask,
            balances: self.funds,
        })
    }

    pub fn allocate(&self, sequence: u64, beneficiaries: u8) -> Result<Allocation> {
        let initial = self.initial()?;
        if beneficiaries >> self.lots.len() != 0
            || sequence == 0 && beneficiaries != initial.beneficiaries
        {
            return Err(RnaError::Transition);
        }
        let mut balances = self.funds;
        for (i, lot) in self.lots.iter().enumerate() {
            let buyer = (beneficiaries >> i) & 1;
            if buyer != lot.seller {
                let (a, b) = (usize::from(lot.seller), usize::from(buyer));
                balances[b] = balances[b]
                    .checked_sub(lot.price)
                    .ok_or(RnaError::Transition)?;
                balances[a] = balances[a]
                    .checked_add(lot.price)
                    .ok_or(RnaError::Transition)?;
            }
        }
        Ok(Allocation {
            sequence,
            beneficiaries,
            balances,
        })
    }

    pub fn check(&self, body: Allocation) -> Result<()> {
        if self.allocate(body.sequence, body.beneficiaries)? != body {
            return Err(RnaError::Transition);
        }
        Ok(())
    }

    pub fn digest(&self, ty: &Hash, body: Allocation, retire: Option<&[u8; 36]>) -> Result<Hash> {
        self.check(body)?;
        let encoded = self.encode()?;
        Ok(match retire {
            None => hash(&[UPDATE, ty, &encoded, &body.encode()]),
            Some(point) => hash(&[RETIRE, ty, &encoded, point, &body.encode()]),
        })
    }

    pub fn verify_signatures(
        &self,
        ty: &Hash,
        body: Allocation,
        retire: Option<&[u8; 36]>,
        sigs: &[u8],
    ) -> Result<()> {
        if sigs.len() != 128 {
            return Err(RnaError::Encoding);
        }
        let digest = self.digest(ty, body, retire)?;
        for (key, sig) in self.keys.iter().zip(sigs.chunks_exact(64)) {
            let key = VerifyingKey::from_sec1_bytes(key).map_err(|_| RnaError::Owner)?;
            let sig = Signature::from_slice(sig).map_err(|_| RnaError::Owner)?;
            key.verify_prehash(&digest, &sig)
                .map_err(|_| RnaError::Owner)?;
        }
        Ok(())
    }

    pub fn data(&self, disputing: bool, body: Allocation) -> Result<Vec<u8>> {
        self.check(body)?;
        if !disputing && body.sequence != 0 {
            return Err(RnaError::Transition);
        }
        let mut out = self.encode()?;
        out.push(u8::from(disputing));
        out.extend_from_slice(&body.encode());
        Ok(out)
    }
}

pub fn parse_state(data: &[u8]) -> Result<(Terms, bool, Allocation)> {
    if !(TERMS + 1 + BODY..=MAX_DATA).contains(&data.len()) {
        return Err(RnaError::Encoding);
    }
    let split = data.len() - 1 - BODY;
    let terms = Terms::parse(&data[..split])?;
    let dispute = data[split];
    let body = Allocation::parse(&data[split + 1..])?;
    if dispute > 1 || dispute == 0 && body.sequence != 0 {
        return Err(RnaError::Transition);
    }
    terms.check(body)?;
    Ok((terms, dispute == 1, body))
}

#[cfg(feature = "rna-growth")]
pub mod live;
