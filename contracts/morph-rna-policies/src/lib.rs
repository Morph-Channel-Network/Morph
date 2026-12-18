#![no_std]
#![forbid(unsafe_code)]
//! Example applications built independently from the RNA core and native rule.
mod layout;
pub use layout::LayoutPolicy;
use morph_script_common::{
    read_u16, read_u32, read_u64,
    rna::{Checkpoint, Event, Hash, Policy, Result, RnaArgs, RnaError, state_root},
    spore_custody::WearTrace,
    spore_rna::INITIAL_DURABILITY,
};

/// Keep the existing action encoding and resource arithmetic. One submitted
/// trace is one RNA revision, regardless of the number of wear rows in it.
pub struct WearPolicy;
impl Policy for WearPolicy {
    fn initial(_: &RnaArgs) -> Hash {
        state_root(&INITIAL_DURABILITY.to_le_bytes())
    }

    fn validate(_: &RnaArgs, _: Checkpoint, event: Event<'_>) -> Result<()> {
        WearTrace::parse(event.action)?;
        if event.before.len() != 2 || event.action[1] == 0 {
            return Err(RnaError::Encoding);
        }
        let initial = read_u16(event.before, 0);
        if initial > INITIAL_DURABILITY {
            return Err(RnaError::Transition);
        }
        let left = event.action[4..]
            .chunks_exact(3)
            .try_fold(initial, |left, row| {
                left.checked_sub(read_u16(row, 1))
                    .ok_or(RnaError::Transition)
            })?;
        if event.after != left.to_le_bytes() {
            return Err(RnaError::Transition);
        }
        Ok(())
    }
}

/// A portable equipment service book. Cumulative hours never reset. Service
/// restores the interval and calibration replaces an independent class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Meter {
    pub hours: u64,
    pub services: u32,
    pub remaining: u16,
    pub class: u8,
}

impl Meter {
    pub const INTERVAL: u16 = 1000;
    pub const NEW: Self = Self {
        hours: 0,
        services: 0,
        remaining: Self::INTERVAL,
        class: 0,
    };

    pub fn encode(self) -> [u8; 15] {
        let mut out = [0; 15];
        out[..8].copy_from_slice(&self.hours.to_le_bytes());
        out[8..12].copy_from_slice(&self.services.to_le_bytes());
        out[12..14].copy_from_slice(&self.remaining.to_le_bytes());
        out[14] = self.class;
        out
    }

    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() != 15 || data[14] > 4 || read_u16(data, 12) > Self::INTERVAL {
            return Err(RnaError::Encoding);
        }
        Ok(Self {
            hours: read_u64(data, 0),
            services: read_u32(data, 8),
            remaining: read_u16(data, 12),
            class: data[14],
        })
    }

    pub fn apply(mut self, action: &[u8]) -> Result<Self> {
        match action {
            [1, lo, hi] if (*lo, *hi) != (0, 0) => {
                let hours = u16::from_le_bytes([*lo, *hi]);
                self.hours = self
                    .hours
                    .checked_add(hours.into())
                    .ok_or(RnaError::Transition)?;
                self.remaining = self
                    .remaining
                    .checked_sub(hours)
                    .ok_or(RnaError::Transition)?;
            }
            [2] if self.remaining < Self::INTERVAL => {
                self.services = self.services.checked_add(1).ok_or(RnaError::Transition)?;
                self.remaining = Self::INTERVAL;
            }
            [3, class @ 1..=4] if *class != self.class => self.class = *class,
            _ => return Err(RnaError::Transition),
        }
        Ok(self)
    }
}

pub struct MeterPolicy;
impl Policy for MeterPolicy {
    fn initial(_: &RnaArgs) -> Hash {
        state_root(&Meter::NEW.encode())
    }
    fn validate(_: &RnaArgs, _: Checkpoint, event: Event<'_>) -> Result<()> {
        let expected = Meter::parse(event.before)?.apply(event.action)?;
        if event.after != expected.encode() {
            return Err(RnaError::Transition);
        }
        Ok(())
    }
}
