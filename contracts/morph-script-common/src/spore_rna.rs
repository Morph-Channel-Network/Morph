//! Wallet pairing for a bounded native Spore v3 profile.
use crate::{blake2b256, read_u16, read_u32, read_u64};

pub const RNA_ARGS_LEN: usize = 64;
pub const RNA_STATE_LEN: usize = 24;
pub const RNA_POLICY_LEN: usize = 200;
pub const RNA_POLICY_MAGIC: &[u8; 8] = b"MORPHRP!";
pub const SPORE_MIME_PREFIX: &[u8] = b"application/x-morph-rna;mutant[]=";
pub const INITIAL_DURABILITY: u16 = 80;
pub const SECP256K1_BLAKE160: [u8; 32] = [
    0x9b, 0xd7, 0xe0, 0x6f, 0x3e, 0xcf, 0x4b, 0xe0, 0xf2, 0xfc, 0xd2, 0x18, 0x8b, 0x23, 0xf1, 0xb9,
    0xfc, 0xc8, 0x8e, 0x5d, 0x4b, 0x65, 0xa8, 0x63, 0x7b, 0x17, 0x72, 0x3b, 0xbd, 0xa3, 0xcc, 0xe8,
];
pub const PAIRED_SPORE_DATA_LEN: usize = 16 + 4 + SPORE_MIME_PREFIX.len() + 64 + 4 + 32;

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
#[repr(i8)]
pub enum RnaError {
    Shape = 72,
    Encoding = 73,
    Deployment = 74,
    Pair = 75,
    Transition = 76,
    Owner = 77,
}
pub type Result<T> = core::result::Result<T, RnaError>;

fn fixed(raw: &[u8]) -> Result<[u8; 32]> {
    let bytes = raw.try_into().map_err(|_| RnaError::Encoding)?;
    if bytes == [0; 32] {
        return Err(RnaError::Encoding);
    }
    Ok(bytes)
}

pub fn lower_hex32(raw: &[u8]) -> Result<[u8; 32]> {
    if raw.len() != 64 {
        return Err(RnaError::Encoding);
    }
    fn digit(input: u8) -> Result<u8> {
        match input {
            b'0'..=b'9' => Ok(input - b'0'),
            b'a'..=b'f' => Ok(input - b'a' + 10),
            _ => Err(RnaError::Encoding),
        }
    }
    let mut result = [0; 32];
    for (out, pair) in result.iter_mut().zip(raw.chunks_exact(2)) {
        *out = digit(pair[0])? << 4 | digit(pair[1])?;
    }
    fixed(&result)
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct RnaPolicy {
    pub spore_type: [u8; 32],
    pub spore_elf: [u8; 32],
    pub mutant_type: [u8; 32],
    pub mutant_elf: [u8; 32],
    pub rule_id: [u8; 32],
    pub rule_elf: [u8; 32],
}

impl RnaPolicy {
    pub fn parse(raw: &[u8]) -> Result<Self> {
        if raw.len() != RNA_POLICY_LEN || &raw[..8] != RNA_POLICY_MAGIC {
            return Err(RnaError::Encoding);
        }
        let policy = Self {
            spore_type: fixed(&raw[8..40])?,
            spore_elf: fixed(&raw[40..72])?,
            mutant_type: fixed(&raw[72..104])?,
            mutant_elf: fixed(&raw[104..136])?,
            rule_id: fixed(&raw[136..168])?,
            rule_elf: fixed(&raw[168..200])?,
        };
        if policy.mutant_type == policy.spore_type {
            return Err(RnaError::Deployment);
        }
        Ok(policy)
    }

    pub fn encode(self) -> Result<[u8; RNA_POLICY_LEN]> {
        let mut bytes = [0; RNA_POLICY_LEN];
        bytes[..8].copy_from_slice(RNA_POLICY_MAGIC);
        for (slot, value) in bytes[8..].chunks_exact_mut(32).zip([
            self.spore_type,
            self.spore_elf,
            self.mutant_type,
            self.mutant_elf,
            self.rule_id,
            self.rule_elf,
        ]) {
            slot.copy_from_slice(&value);
        }
        Self::parse(&bytes)?;
        Ok(bytes)
    }

    pub fn data_hash(self) -> Result<[u8; 32]> {
        Ok(blake2b256(&[&self.encode()?]))
    }
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct RnaArgs {
    pub spore_identity: [u8; 32],
    pub policy: [u8; 32],
}

impl RnaArgs {
    pub fn parse(raw: &[u8]) -> Result<Self> {
        if raw.len() != RNA_ARGS_LEN {
            return Err(RnaError::Encoding);
        }
        Ok(Self {
            spore_identity: fixed(&raw[..32])?,
            policy: fixed(&raw[32..])?,
        })
    }

    pub fn encode(self) -> [u8; RNA_ARGS_LEN] {
        let mut bytes = [0; RNA_ARGS_LEN];
        bytes[..32].copy_from_slice(&self.spore_identity);
        bytes[32..].copy_from_slice(&self.policy);
        bytes
    }
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct SporePairTag {
    /// Immutable application descriptor digest, absent in policy-only pairs.
    pub identity: Option<[u8; 32]>,
    pub policy: [u8; 32],
    pub rule_id: [u8; 32],
}

impl SporePairTag {
    /// Unclustered native SporeData. A policy-only specimen and a specimen
    /// with a portable identity have distinct, fixed content lengths.
    pub fn parse(raw: &[u8]) -> Result<Self> {
        let mime_len = SPORE_MIME_PREFIX.len() + 64;
        let content = 16 + 4 + mime_len;
        let identity = match raw.len() {
            PAIRED_SPORE_DATA_LEN => None,
            n if n == PAIRED_SPORE_DATA_LEN + 32 => {
                let value = fixed(&raw[PAIRED_SPORE_DATA_LEN..])?;
                if value == [0; 32] {
                    return Err(RnaError::Encoding);
                }
                Some(value)
            }
            _ => return Err(RnaError::Encoding),
        };
        if read_u32(raw, content) as usize != raw.len() - content - 4
            || read_u32(raw, 0) as usize != raw.len()
            || read_u32(raw, 4) != 16
            || read_u32(raw, 8) as usize != content
            || read_u32(raw, 12) as usize != raw.len()
            || read_u32(raw, 16) as usize != mime_len
        {
            return Err(RnaError::Encoding);
        }
        let rule = raw[20..content]
            .strip_prefix(SPORE_MIME_PREFIX)
            .ok_or(RnaError::Encoding)?;
        Ok(Self {
            identity,
            policy: fixed(&raw[content + 4..PAIRED_SPORE_DATA_LEN])?,
            rule_id: lower_hex32(rule)?,
        })
    }

    pub fn encode(self) -> Result<alloc::vec::Vec<u8>> {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mime = (SPORE_MIME_PREFIX.len() + 64) as u32;
        let content = 20 + mime;
        let size = if self.identity.is_some() { 64 } else { 32 };
        let end = content + 4 + size;
        let mut data = alloc::vec::Vec::with_capacity(end as usize);
        for word in [end, 16, content, end, mime] {
            data.extend_from_slice(&word.to_le_bytes());
        }
        data.extend_from_slice(SPORE_MIME_PREFIX);
        for b in self.rule_id {
            data.push(HEX[(b >> 4) as usize]);
            data.push(HEX[(b & 15) as usize]);
        }
        data.extend_from_slice(&size.to_le_bytes());
        data.extend_from_slice(&self.policy);
        if let Some(digest) = self.identity {
            data.extend_from_slice(&digest);
        }
        Self::parse(&data)?;
        Ok(data)
    }
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct RnaState {
    pub sequence: u64,
    pub revision: u64,
    pub durability: u16,
}

impl RnaState {
    pub const INITIAL: Self = Self {
        sequence: 0,
        revision: 0,
        durability: INITIAL_DURABILITY,
    };

    pub fn parse(raw: &[u8]) -> Result<Self> {
        if raw.len() != RNA_STATE_LEN
            || read_u16(raw, 0) != 1
            || read_u16(raw, 2) != 0
            || read_u16(raw, 22) != 0
        {
            return Err(RnaError::Encoding);
        }
        let state = Self {
            sequence: read_u64(raw, 4),
            revision: read_u64(raw, 12),
            durability: read_u16(raw, 20),
        };
        let consumed = INITIAL_DURABILITY
            .checked_sub(state.durability)
            .ok_or(RnaError::Transition)?;
        if state.revision > state.sequence
            || state.revision > u64::from(consumed)
            || (state.revision == 0 && consumed != 0)
        {
            return Err(RnaError::Transition);
        }
        Ok(state)
    }

    pub fn encode(self) -> Result<[u8; RNA_STATE_LEN]> {
        let mut bytes = [0; RNA_STATE_LEN];
        bytes[0] = 1;
        bytes[4..12].copy_from_slice(&self.sequence.to_le_bytes());
        bytes[12..20].copy_from_slice(&self.revision.to_le_bytes());
        bytes[20..22].copy_from_slice(&self.durability.to_le_bytes());
        Self::parse(&bytes)?;
        Ok(bytes)
    }

    pub fn validate_successor(self, next: Self, paired_transfer: bool) -> Result<()> {
        if self.sequence.checked_add(1) != Some(next.sequence) {
            return Err(RnaError::Transition);
        }
        let valid = if paired_transfer {
            self.revision == next.revision && self.durability == next.durability
        } else {
            self.revision.checked_add(1) == Some(next.revision) && self.durability > next.durability
        };
        if !valid {
            return Err(RnaError::Transition);
        }
        Ok(())
    }
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum SporeCall {
    Create,
    Mint {
        rule: usize,
        output: usize,
    },
    Transfer {
        rule: usize,
        input: usize,
        output: usize,
    },
}

impl SporeCall {
    /// The supported subset of the upstream spore-mutant-v1 invocation ABI.
    pub fn parse(args: &[&[u8]]) -> Result<Self> {
        fn index(raw: &[u8]) -> Result<usize> {
            if raw.is_empty() || raw.len() > 2 || (raw.len() > 1 && raw[0] == b'0') {
                return Err(RnaError::Encoding);
            }
            let value = raw.iter().try_fold(0usize, |n, byte| {
                if !byte.is_ascii_digit() {
                    return Err(RnaError::Encoding);
                }
                Ok(n * 10 + usize::from(byte - b'0'))
            })?;
            if value >= 64 {
                return Err(RnaError::Shape);
            }
            Ok(value)
        }

        match args {
            [b"spore-mutant-v1", b"create", rule, b"-", b"-"] => {
                index(rule)?;
                Ok(Self::Create)
            }
            [b"spore-mutant-v1", b"mint", rule, b"-", output] => Ok(Self::Mint {
                rule: index(rule)?,
                output: index(output)?,
            }),
            [b"spore-mutant-v1", b"transfer", rule, input, output] => Ok(Self::Transfer {
                rule: index(rule)?,
                input: index(input)?,
                output: index(output)?,
            }),
            _ => Err(RnaError::Encoding),
        }
    }
}
