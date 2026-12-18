//! Bounded canonical batches for an application-validated paired handover.
//! The policy sees the same old checkpoint and event stream on both paths.
use super::*;

pub const MAX_STEPS: usize = 32;
pub const MAX_EVENTS: usize = 8;
pub const MAX_BATCH: usize = 8192;
pub const MAX_WITNESS: usize = MAX_BATCH + 2048;
const MAGIC: &[u8; 8] = b"RNALOG01";

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Batch {
    events: Vec<Vec<u8>>,
}

impl Batch {
    pub fn len(&self) -> usize {
        self.events.len()
    }
    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }
    pub fn event(&self, i: usize) -> Result<Event<'_>> {
        Event::parse(self.bytes(i)?)
    }
    pub fn bytes(&self, i: usize) -> Result<&[u8]> {
        self.events.get(i).map(Vec::as_slice).ok_or(RnaError::Shape)
    }
    pub fn push(&mut self, event: Event<'_>) -> Result<()> {
        let encoded = event.encode()?;
        if self.len() >= MAX_EVENTS || self.size() + 2 + encoded.len() > MAX_BATCH {
            return Err(RnaError::Shape);
        }
        self.events.push(encoded);
        Ok(())
    }
    fn size(&self) -> usize {
        9 + self.events.iter().map(|v| 2 + v.len()).sum::<usize>()
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut raw = Vec::with_capacity(self.size());
        raw.extend_from_slice(MAGIC);
        raw.push(self.len() as u8);
        for event in &self.events {
            raw.extend_from_slice(&(event.len() as u16).to_le_bytes());
            raw.extend_from_slice(event);
        }
        raw
    }
    pub fn parse(raw: &[u8]) -> Result<Self> {
        if !(9..=MAX_BATCH).contains(&raw.len())
            || &raw[..8] != MAGIC
            || usize::from(raw[8]) > MAX_EVENTS
        {
            return Err(RnaError::Encoding);
        }
        let mut rest = &raw[9..];
        let mut out = Self::default();
        for _ in 0..raw[8] {
            if rest.len() < 2 {
                return Err(RnaError::Encoding);
            }
            let end = 2 + usize::from(read_u16(rest, 0));
            let bytes = rest.get(2..end).ok_or(RnaError::Encoding)?;
            Event::parse(bytes)?;
            out.events.push(bytes.to_vec());
            rest = &rest[end..];
        }
        if !rest.is_empty() {
            return Err(RnaError::Encoding);
        }
        Ok(out)
    }

    pub fn replay(
        &self,
        args: &RnaArgs,
        mut head: Checkpoint,
        mut check: impl FnMut(Checkpoint, Event<'_>, Checkpoint) -> Result<()>,
    ) -> Result<Checkpoint> {
        for i in 0..self.len() {
            let event = self.event(i)?;
            let next = head.successor(args, event)?;
            check(head, event, next)?;
            head = next;
        }
        Ok(head)
    }

    pub fn review<P: Policy>(
        &self,
        args: &RnaArgs,
        head: Checkpoint,
        point: &[u8; 36],
        mode: Verification,
    ) -> Result<Checkpoint> {
        self.replay(args, head, |old, event, new| {
            new.authorize(args, point, mode, event.evidence)?;
            P::validate(args, old, event)
        })
    }
}
