//! Consensus envelope for independently deployed RNA policies. No application
//! state or registry of policy binaries is compiled into the core Type.
use crate::spore_rna::{RNA_POLICY_LEN, RnaPolicy};
use crate::{blake2b256, read_u16, read_u64};
use alloc::vec::Vec;
use k256::ecdsa::{Signature, VerifyingKey, signature::hazmat::PrehashVerifier};

pub use crate::spore_rna::{Result, RnaArgs, RnaError};
#[cfg(feature = "rna-growth")]
pub mod growth;
#[cfg(feature = "rna-market")]
pub mod market;
#[cfg(target_arch = "riscv64")]
pub mod runtime;

pub type Hash = [u8; 32];
pub const MANIFEST_LEN: usize = 8 + RNA_POLICY_LEN + 1 + 32 + 32;
pub const CHECKPOINT_LEN: usize = 72;
pub const MAX_FIELD: usize = 1024;
pub const MAX_EVENT: usize = 16 + 4 * MAX_FIELD;
const MAGIC: &[u8; 8] = b"MORPHRN2";
const EVENT: &[u8; 8] = b"RNASTEP2";
const STATE: &[u8] = b"morph/rna/state/v2";
const GENESIS: &[u8] = b"morph/rna/genesis/v2";
const STEP: &[u8] = b"morph/rna/step/v2";
const ISSUER: &[u8] = b"morph/rna/issuer/v2";
const RECEIPT: &[u8] = b"morph/rna/receipt/v2";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Verification {
    Deterministic,
    Attested(Hash),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Manifest {
    pub native: RnaPolicy,
    pub program: Hash,
    pub verification: Verification,
}

impl Manifest {
    pub fn encode(&self) -> Result<[u8; MANIFEST_LEN]> {
        let mut out = [0; MANIFEST_LEN];
        out[..8].copy_from_slice(MAGIC);
        out[8..208].copy_from_slice(&self.native.encode()?);
        out[209..241].copy_from_slice(&self.program);
        if let Verification::Attested(key) = self.verification {
            out[208] = 1;
            out[241..].copy_from_slice(&key);
        }
        Self::parse(&out)?;
        Ok(out)
    }

    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() != MANIFEST_LEN || &data[..8] != MAGIC {
            return Err(RnaError::Encoding);
        }
        let verification = match data[208] {
            0 if data[241..] == [0; 32] => Verification::Deterministic,
            1 => Verification::Attested(hash(&data[241..])?),
            _ => return Err(RnaError::Encoding),
        };
        Ok(Self {
            native: RnaPolicy::parse(&data[8..208])?,
            program: hash(&data[209..241])?,
            verification,
        })
    }

    pub fn id(&self) -> Result<Hash> {
        Ok(blake2b256(&[&self.encode()?]))
    }
}

fn hash(raw: &[u8]) -> Result<Hash> {
    let value: Hash = raw.try_into().map_err(|_| RnaError::Encoding)?;
    if value == [0; 32] {
        return Err(RnaError::Encoding);
    }
    Ok(value)
}

pub fn state_root(bytes: &[u8]) -> Hash {
    blake2b256(&[STATE, bytes])
}
pub fn issuer_id(key: &[u8; 33]) -> Hash {
    blake2b256(&[ISSUER, key])
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub revision: u64,
    pub state_root: Hash,
    pub history_root: Hash,
}

impl Checkpoint {
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() != CHECKPOINT_LEN {
            return Err(RnaError::Encoding);
        }
        Ok(Self {
            revision: read_u64(data, 0),
            state_root: hash(&data[8..40])?,
            history_root: hash(&data[40..])?,
        })
    }

    pub fn encode(self) -> [u8; CHECKPOINT_LEN] {
        let mut out = [0; CHECKPOINT_LEN];
        out[..8].copy_from_slice(&self.revision.to_le_bytes());
        out[8..40].copy_from_slice(&self.state_root);
        out[40..].copy_from_slice(&self.history_root);
        out
    }

    pub fn genesis(args: &RnaArgs, root: Hash) -> Self {
        Self {
            revision: 0,
            state_root: root,
            history_root: blake2b256(&[GENESIS, &args.encode(), &root]),
        }
    }

    /// Commitment arithmetic alone never authorizes a transition.
    pub fn successor(self, args: &RnaArgs, event: Event<'_>) -> Result<Self> {
        event.bounds()?;
        if state_root(event.before) != self.state_root {
            return Err(RnaError::Transition);
        }
        let root = state_root(event.after);
        let revision = self.revision.checked_add(1).ok_or(RnaError::Transition)?;
        Ok(Self {
            revision,
            state_root: root,
            history_root: blake2b256(&[
                STEP,
                &args.encode(),
                &self.encode(),
                &revision.to_le_bytes(),
                &root,
                event.action,
            ]),
        })
    }

    pub fn receipt(self, args: &RnaArgs, input: &[u8; 36]) -> Hash {
        blake2b256(&[RECEIPT, &args.encode(), input, &self.encode()])
    }

    pub fn authorize(
        self,
        args: &RnaArgs,
        input: &[u8; 36],
        mode: Verification,
        evidence: &[u8],
    ) -> Result<()> {
        match mode {
            Verification::Deterministic if evidence.is_empty() => Ok(()),
            Verification::Attested(id) if evidence.len() == 97 => {
                let key = evidence[..33].try_into().map_err(|_| RnaError::Encoding)?;
                if issuer_id(key) != id {
                    return Err(RnaError::Owner);
                }
                let key = VerifyingKey::from_sec1_bytes(key).map_err(|_| RnaError::Owner)?;
                let sig = Signature::try_from(&evidence[33..]).map_err(|_| RnaError::Owner)?;
                key.verify_prehash(&self.receipt(args, input), &sig)
                    .map_err(|_| RnaError::Owner)
            }
            _ => Err(RnaError::Owner),
        }
    }
}

/// WitnessArgs.input_type on the RNA input. Receipt bytes stay outside the
/// signed history, so constructing a receipt never requires a fixed point.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Event<'a> {
    pub before: &'a [u8],
    pub after: &'a [u8],
    pub action: &'a [u8],
    pub evidence: &'a [u8],
}

impl<'a> Event<'a> {
    fn fields(self) -> [&'a [u8]; 4] {
        [self.before, self.after, self.action, self.evidence]
    }

    fn bounds(self) -> Result<()> {
        if self.fields().iter().any(|v| v.len() > MAX_FIELD)
            || self.before.is_empty()
            || self.after.is_empty()
            || self.action.is_empty()
        {
            return Err(RnaError::Encoding);
        }
        Ok(())
    }

    pub fn encode(self) -> Result<Vec<u8>> {
        self.bounds()?;
        let mut out = EVENT.to_vec();
        for bytes in self.fields() {
            out.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
        }
        for bytes in self.fields() {
            out.extend_from_slice(bytes);
        }
        Ok(out)
    }

    pub fn parse(raw: &'a [u8]) -> Result<Self> {
        if !(16..=MAX_EVENT).contains(&raw.len()) || &raw[..8] != EVENT {
            return Err(RnaError::Encoding);
        }
        let mut start = 16;
        let mut field = |i| {
            let end = start + usize::from(read_u16(raw, i));
            let bytes = raw.get(start..end).ok_or(RnaError::Encoding)?;
            start = end;
            Ok(bytes)
        };
        let event = Self {
            before: field(8)?,
            after: field(10)?,
            action: field(12)?,
            evidence: field(14)?,
        };
        if start != raw.len() {
            return Err(RnaError::Encoding);
        }
        event.bounds()?;
        Ok(event)
    }
}

/// Optional Rust adapter. The VM ABI is the script group and witness, so a
/// third-party implementation need not link this crate or use Rust.
pub trait Policy {
    fn initial(args: &RnaArgs) -> Hash;
    fn validate(args: &RnaArgs, previous: Checkpoint, event: Event<'_>) -> Result<()>;
}
