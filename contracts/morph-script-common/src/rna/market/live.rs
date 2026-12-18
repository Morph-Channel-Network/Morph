//! A signed ordered record of who controlled each asset when it evolved.
//! Only the commitment occupies the State. Publication supplies all events.
use super::*;
use crate::rna::{
    Event,
    growth::{Batch, MAX_BATCH, MAX_EVENTS, MAX_STEPS},
};
use alloc::vec;
const MAGIC2: &[u8; 8] = b"MORPHMX2";
const HISTORY: &[u8] = b"morph/rna-market/history/v2";
const SIGN: &[u8] = b"morph/rna-market/authorization/v2";
const MOVE: u8 = 128;
pub const DATA_LIMIT: usize = MAX_DATA + 32;
pub const MAX_CONTROL: usize = 130 + MAX_STEPS;
pub const fn witness_index(slot: usize) -> usize {
    2 + 2 * slot
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Head {
    pub allocation: Allocation,
    pub history: Hash,
}

impl Head {
    pub fn opening(terms: &Terms) -> Result<Self> {
        Ok(Self {
            allocation: terms.initial()?,
            history: [0; 32],
        })
    }
    pub fn data(self, terms: &Terms, disputing: bool) -> Result<Vec<u8>> {
        if self.allocation.sequence > MAX_STEPS as u64
            || (self.allocation.sequence == 0) != (self.history == [0; 32])
        {
            return Err(RnaError::Transition);
        }
        let mut data = terms.data(disputing, self.allocation)?;
        data[..8].copy_from_slice(MAGIC2);
        data.extend_from_slice(&self.history);
        Ok(data)
    }
    fn scope(&self, market: &Hash) -> Hash {
        hash(&[SIGN, market, &self.history])
    }
    pub fn digest(self, terms: &Terms, market: &Hash, retire: Option<&[u8; 36]>) -> Result<Hash> {
        terms.digest(&self.scope(market), self.allocation, retire)
    }
    pub fn verify(
        self,
        terms: &Terms,
        market: &Hash,
        retire: Option<&[u8; 36]>,
        sigs: &[u8],
    ) -> Result<()> {
        terms.verify_signatures(&self.scope(market), self.allocation, retire, sigs)
    }
}

pub fn parse(raw: &[u8]) -> Result<(Terms, bool, Head)> {
    if !(TERMS + 1 + BODY + 32..=DATA_LIMIT).contains(&raw.len()) || &raw[..8] != MAGIC2 {
        return Err(RnaError::Encoding);
    }
    let split = raw.len() - 32;
    let mut prefix = raw[..split].to_vec();
    prefix[..8].copy_from_slice(MAGIC);
    let (terms, challenge, allocation) = parse_state(&prefix)?;
    let head = Head {
        allocation,
        history: raw[split..].try_into().map_err(|_| RnaError::Shape)?,
    };
    if head.data(&terms, challenge)? != raw {
        return Err(RnaError::Encoding);
    }
    Ok((terms, challenge, head))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Journal {
    turns: Vec<u8>,
    batches: [Batch; MAX_LOTS],
}
impl Default for Journal {
    fn default() -> Self {
        Self {
            turns: Vec::new(),
            batches: core::array::from_fn(|_| Batch::default()),
        }
    }
}
impl Journal {
    pub fn move_to(&mut self, mask: u8) -> Result<()> {
        if self.turns.len() >= MAX_STEPS || mask >= 1 << MAX_LOTS {
            return Err(RnaError::Shape);
        }
        self.turns.push(MOVE | mask);
        Ok(())
    }
    pub fn advance(&mut self, slot: usize, event: Event<'_>) -> Result<()> {
        if self.turns.len() >= MAX_STEPS
            || self.batches.iter().map(Batch::len).sum::<usize>() >= MAX_EVENTS
        {
            return Err(RnaError::Shape);
        }
        self.batches
            .get_mut(slot)
            .ok_or(RnaError::Pair)?
            .push(event)?;
        self.turns.push(slot as u8);
        Ok(())
    }
    pub fn batch(&self, slot: usize) -> Result<&Batch> {
        self.batches.get(slot).ok_or(RnaError::Pair)
    }
    pub fn turns(&self) -> &[u8] {
        &self.turns
    }
    pub fn from_parts(turns: &[u8], mut load: impl FnMut(usize) -> Result<Batch>) -> Result<Self> {
        if turns.len() > MAX_STEPS {
            return Err(RnaError::Shape);
        }
        let mut journal = Self::default();
        for (slot, batch) in journal.batches.iter_mut().enumerate() {
            if turns.contains(&(slot as u8)) {
                *batch = load(slot)?;
            }
        }
        journal.turns.extend_from_slice(turns);
        journal.bounds()?;
        Ok(journal)
    }
    fn bounds(&self) -> Result<()> {
        let mut n = 0;
        for (slot, b) in self.batches.iter().enumerate() {
            if self
                .turns
                .iter()
                .filter(|&&t| usize::from(t) == slot)
                .count()
                != b.len()
            {
                return Err(RnaError::Shape);
            }
            n += b.len();
        }
        if n > MAX_EVENTS
            || self
                .turns
                .iter()
                .any(|t| *t >= MAX_LOTS as u8 && !(MOVE..MOVE + 16).contains(t))
        {
            return Err(RnaError::Encoding);
        }
        Ok(())
    }
    /// Rebuild the complete prefix, including sale-only turns. A higher
    /// sequence cannot replace a published earlier sale or erase training.
    pub fn extend(&self, terms: &Terms, prior: Head) -> Result<Head> {
        self.bounds()?;
        let mut head = Head::opening(terms)?;
        if prior.allocation.sequence == 0 && prior != head {
            return Err(RnaError::Transition);
        }
        let mut indexes = [0; MAX_LOTS];
        let mut mask = head.allocation.beneficiaries;
        for (i, &tag) in self.turns.iter().enumerate() {
            if tag & MOVE != 0 {
                let next = tag ^ MOVE;
                if next == mask || next >> terms.lots.len() != 0 {
                    return Err(RnaError::Transition);
                }
                mask = next;
                head.history = hash(&[HISTORY, &head.history, &[tag]]);
            } else {
                let slot = usize::from(tag);
                if slot >= terms.lots.len() {
                    return Err(RnaError::Pair);
                }
                let bytes = self.batch(slot)?.bytes(indexes[slot])?;
                head.history = hash(&[HISTORY, &head.history, &[tag], bytes]);
                indexes[slot] += 1;
            }
            let sequence = (i + 1) as u64;
            if sequence == prior.allocation.sequence
                && (head.history != prior.history
                    || prior.allocation != terms.allocate(sequence, mask)?)
            {
                return Err(RnaError::Transition);
            }
        }
        if (self.turns.len() as u64) < prior.allocation.sequence {
            return Err(RnaError::Transition);
        }
        head.allocation = terms.allocate(self.turns.len() as u64, mask)?;
        Ok(head)
    }
    pub fn head(&self, terms: &Terms) -> Result<Head> {
        self.extend(terms, Head::opening(terms)?)
    }
    pub fn control(&self, op: u8, sigs: &[u8]) -> Result<Vec<u8>> {
        match op {
            START if self.turns.is_empty() && sigs.is_empty() => return Ok(vec![START]),
            FINAL if sigs.is_empty() => {}
            PUBLISH | CLOSE if sigs.len() == 128 => {}
            _ => return Err(RnaError::Encoding),
        }
        let mut out = vec![op];
        out.extend_from_slice(sigs);
        out.push(self.turns.len() as u8);
        out.extend_from_slice(&self.turns);
        Ok(out)
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.bounds()?;
        let mut out = vec![self.turns.len() as u8];
        out.extend_from_slice(&self.turns);
        for batch in &self.batches {
            if !batch.is_empty() {
                let event = batch.encode();
                out.extend_from_slice(&(event.len() as u16).to_le_bytes());
                out.extend(event);
            }
        }
        Ok(out)
    }
    pub fn parse(raw: &[u8]) -> Result<Self> {
        let end = 1 + usize::from(*raw.first().ok_or(RnaError::Encoding)?);
        let turns = raw.get(1..end).ok_or(RnaError::Shape)?;
        let mut rest = &raw[end..];
        let out = Self::from_parts(turns, |_| {
            if rest.len() < 2 {
                return Err(RnaError::Shape);
            }
            let len = usize::from(crate::read_u16(rest, 0));
            if len > MAX_BATCH {
                return Err(RnaError::Shape);
            }
            let batch = Batch::parse(rest.get(2..2 + len).ok_or(RnaError::Encoding)?)?;
            rest = &rest[2 + len..];
            Ok(batch)
        })?;
        if !rest.is_empty() {
            return Err(RnaError::Encoding);
        }
        Ok(out)
    }
}
