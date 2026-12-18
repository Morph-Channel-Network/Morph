use crate::*;
use ckb_std::{
    ckb_constants::Source::{self, GroupInput, GroupOutput, Input, Output},
    ckb_types::{packed::Script, prelude::*},
    error::SysError,
    high_level::*,
};
use morph_script_common::{
    blake2b256 as hash, relative_block_since,
    rna::{CHECKPOINT_LEN, Checkpoint, Hash, Result, RnaArgs, RnaError},
    spore_rna::{PAIRED_SPORE_DATA_LEN, SporePairTag, lower_hex32},
    validate_relative_block_since,
};

fn shape(_: SysError) -> RnaError {
    RnaError::Shape
}
fn require(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(RnaError::Transition)
    }
}
fn cell(i: usize, s: Source) -> Result<AssetCell> {
    Ok(AssetCell {
        ty: load_cell_type_hash(i, s)
            .map_err(shape)?
            .ok_or(RnaError::Pair)?,
        capacity: load_cell_capacity(i, s).map_err(shape)?,
        data: load_cell_data_hash(i, s).map_err(shape)?,
    })
}
fn owner(i: usize, s: Source) -> Result<Hash> {
    load_cell_lock_hash(i, s).map_err(shape)
}
fn pair(i: usize, s: Source, lock: Hash) -> Result<Hash> {
    require(owner(i, s)? == lock && owner(i + 1, s)? == lock)?;
    Ok(commitment(cell(i, s)?, cell(i + 1, s)?))
}

fn bytes<const N: usize>(index: usize, source: Source) -> Result<[u8; N]> {
    let mut buf = [0; N];
    require(ckb_std::syscalls::load_cell_data(&mut buf, 0, index, source).map_err(shape)? == N)?;
    Ok(buf)
}

fn plain(i: usize, s: Source, party: Hash, amount: u64) -> Result<()> {
    require(
        owner(i, s)? == party
            && load_cell_type_hash(i, s).map_err(shape)?.is_none()
            && load_cell_capacity(i, s).map_err(shape)? == amount
            && load_cell_data_hash(i, s).map_err(shape)? == [0; 32],
    )
}

struct Market {
    id: Hash,
    state: Hash,
    vault: Hash,
}

impl Market {
    fn new(script: &Script, id: Hash) -> Self {
        let role = |tag| {
            script
                .clone()
                .as_builder()
                .args(lock_args(tag, &id).as_slice().pack())
                .build()
                .calc_script_hash()
                .unpack()
        };
        Self {
            id,
            state: role(STATE),
            vault: role(VAULT),
        }
    }

    // Only plain external fee funds or change can follow the committed cells.
    fn tail(&self, from: usize, s: Source) -> Result<()> {
        for i in from..=64 {
            match load_cell_type_hash(i, s) {
                Err(SysError::IndexOutOfBound) => return Ok(()),
                Ok(None) if i < 64 => {
                    let lock = owner(i, s)?;
                    require(
                        lock != self.vault
                            && lock != self.state
                            && load_cell_data_hash(i, s).map_err(shape)? == [0; 32],
                    )?;
                }
                _ => return Err(RnaError::Shape),
            }
        }
        Err(RnaError::Shape)
    }

    #[cfg(not(feature = "growth"))]
    fn read(&self, source: Source) -> Result<(Terms, bool, Allocation)> {
        require(
            owner(0, source)? == self.state
                && load_cell_type_hash(0, source).map_err(shape)? == Some(self.id),
        )?;
        let mut buf = [0; MAX_DATA];
        let n = ckb_std::syscalls::load_cell_data(&mut buf, 0, 0, source).map_err(shape)?;
        let parsed = parse_state(buf.get(..n).ok_or(RnaError::Shape)?)?;
        require(
            load_cell_capacity(0, source).map_err(shape)? == parsed.0.funds[0] + parsed.0.funds[1],
        )?;
        Ok(parsed)
    }

    fn open(&self, anchor: &[u8], core: &Hash) -> Result<()> {
        let first = load_input(0, Input).map_err(shape)?;
        require(anchor == hash(&[first.as_slice(), &0u64.to_le_bytes()]))?;
        let (terms, disputing, body) = self.read(Output)?;
        require(!disputing && body == terms.initial()?)?;
        let mut longest_lock = 40; // vault args
        for party in 0..2 {
            plain(party, Input, terms.owners[party], terms.funds[party])?;
            let script = load_cell_lock(party, Input).map_err(shape)?;
            // In the worst case this party buys every lot it does not own.
            // The smallest payout must still hold this exact lock.
            let args = script.args().raw_data().len() as u64;
            longest_lock = longest_lock.max(args);
            let occupied = (8 + 33 + args) * 100_000_000;
            let mut left = terms.funds[party];
            for lot in &terms.lots {
                if usize::from(lot.seller) != party {
                    left = left.checked_sub(lot.price).ok_or(RnaError::Transition)?;
                }
            }
            require(left >= occupied)?;
        }
        for (slot, lot) in terms.lots.iter().enumerate() {
            let i = 2 + slot * 2;
            let ty = load_cell_type(i + 1, Input)
                .map_err(shape)?
                .ok_or(RnaError::Pair)?;
            let args = RnaArgs::parse(&ty.args().raw_data())?;
            let tag = SporePairTag::parse(&bytes::<{ PAIRED_SPORE_DATA_LEN + 32 }>(i, Input)?)?;
            Checkpoint::parse(&bytes::<CHECKPOINT_LEN>(i + 1, Input)?)?;
            // Capacity must fit both possible recipients, even if the
            // current owner's lock is much shorter than the buyer's.
            let prefix = 8 + 33 + longest_lock + 33;
            let spore_args = load_cell_type(i, Input)
                .map_err(shape)?
                .ok_or(RnaError::Pair)?
                .args()
                .raw_data()
                .len() as u64;
            require(
                cell(i, Input)?.capacity
                    >= (prefix + spore_args + (PAIRED_SPORE_DATA_LEN + 32) as u64) * 100_000_000
                    && cell(i + 1, Input)?.capacity
                        >= (prefix + 64 + CHECKPOINT_LEN as u64) * 100_000_000,
            )?;
            require(
                ty.hash_type().as_slice() == [2]
                    && ty.code_hash().as_slice() == core
                    && args.spore_identity == cell(i, Input)?.ty
                    && tag.policy == args.policy
                    && pair(i, Input, terms.owners[usize::from(lot.seller)])? == lot.pair
                    && pair(i - 1, Output, self.vault)? == lot.pair,
            )?;
        }
        self.tail(2 + 2 * terms.lots.len(), Input)?;
        self.tail(1 + 2 * terms.lots.len(), Output)
    }

    #[cfg(not(feature = "growth"))]
    fn spend(&self, continues: bool) -> Result<()> {
        let (terms, disputing, old) = self.read(Input)?;
        let mut buf = [0; 1 + 128 + BODY];
        let n = ckb_std::syscalls::load_witness(&mut buf, 0, 0, Input).map_err(shape)?;
        let witness = buf.get(..n).ok_or(RnaError::Shape)?;
        if continues {
            let (next, challenge, body) = self.read(Output)?;
            require(terms == next && challenge)?;
            self.tail(1, Input)?;
            self.tail(1, Output)?;
            return match witness {
                [START] if !disputing && body == old => Ok(()),
                [PUBLISH, sigs @ ..] if body.sequence > old.sequence => {
                    terms.verify_signatures(&self.id, body, None, sigs)
                }
                _ => Err(RnaError::Transition),
            };
        }
        let body = match witness {
            [FINAL] if disputing => {
                let since = load_input_since(0, Input).map_err(shape)?;
                let delay = relative_block_since(terms.delay).map_err(|_| RnaError::Transition)?;
                validate_relative_block_since(since, delay).map_err(|_| RnaError::Transition)?;
                old
            }
            [CLOSE, raw @ ..] if raw.len() == 128 + BODY => {
                let body = Allocation::parse(&raw[128..])?;
                require(body == old || body.sequence > old.sequence)?;
                let point = load_input_out_point(0, Input).map_err(shape)?;
                terms.verify_signatures(
                    &self.id,
                    body,
                    Some(point.as_slice().try_into().map_err(|_| RnaError::Shape)?),
                    &raw[..128],
                )?;
                body
            }
            _ => return Err(RnaError::Transition),
        };
        for party in 0..2 {
            plain(party, Output, terms.owners[party], body.balances[party])?;
        }
        for (i, lot) in terms.lots.iter().enumerate() {
            let buyer = usize::from((body.beneficiaries >> i) & 1);
            require(
                pair(1 + 2 * i, Input, self.vault)? == lot.pair
                    && pair(2 + 2 * i, Output, terms.owners[buyer])? == lot.pair,
            )?;
        }
        self.tail(1 + 2 * terms.lots.len(), Input)?;
        self.tail(2 + 2 * terms.lots.len(), Output)
    }
}

// A single ELF has disjoint Type and lock roles. Each lock requires the
// exact market Type on input zero. That Type executes all settlement checks.
pub fn verify(core_hex: &str) -> Result<()> {
    let script = load_script().map_err(shape)?;
    #[cfg(not(feature = "growth"))]
    require(script.hash_type().as_slice() == [2])?;
    #[cfg(feature = "growth")]
    require(script.hash_type().as_slice() == [4])?;
    let raw = script.args().raw_data();
    if raw.len() == 40 {
        let ty = load_cell_type(0, Input)
            .map_err(shape)?
            .ok_or(RnaError::Pair)?;
        require(
            (&raw[..8] == STATE || &raw[..8] == VAULT)
                && ty.args().raw_data().len() == 32
                && ty.code_hash() == script.code_hash()
                && ty.hash_type() == script.hash_type()
                && ty.calc_script_hash().as_slice() == &raw[8..],
        )?;
        return Ok(());
    }
    require(raw.len() == 32)?;
    let m = Market::new(&script, load_script_hash().map_err(shape)?);
    let one = |s| match (load_cell_capacity(0, s), load_cell_capacity(1, s)) {
        (Ok(_), Err(SysError::IndexOutOfBound)) => Ok(true),
        (Err(SysError::IndexOutOfBound), Err(SysError::IndexOutOfBound)) => Ok(false),
        _ => Err(RnaError::Shape),
    };
    match (one(GroupInput)?, one(GroupOutput)?) {
        (false, true) => m.open(&raw, &lower_hex32(core_hex.as_bytes())?),
        (true, continues) => m.spend(continues),
        _ => Err(RnaError::Shape),
    }
}

#[cfg(feature = "growth")]
mod live;
