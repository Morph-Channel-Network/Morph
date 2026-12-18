//! Growth-enabled funding uses a distinct Data2 executable. During a
//! challenge the Vault remains untouched. Only live, explicitly ordered
//! code deps may supply the frozen pair for policy preflight.
use super::*;
use morph_script_common::rna::{
    market::live::{DATA_LIMIT, Head, Journal, MAX_CONTROL, parse, witness_index},
    runtime::channel::{batch, preflight},
};

impl Market {
    fn live(&self, source: Source) -> Result<(Terms, bool, Head)> {
        require(
            owner(0, source)? == self.state
                && load_cell_type_hash(0, source).map_err(shape)? == Some(self.id),
        )?;
        let mut data = [0; DATA_LIMIT];
        let n = ckb_std::syscalls::load_cell_data(&mut data, 0, 0, source).map_err(shape)?;
        let parsed = parse(data.get(..n).ok_or(RnaError::Encoding)?)?;
        require(
            load_cell_capacity(0, source).map_err(shape)? == parsed.0.funds[0] + parsed.0.funds[1],
        )?;
        Ok(parsed)
    }

    pub(super) fn read(&self, source: Source) -> Result<(Terms, bool, Allocation)> {
        let (terms, dispute, head) = self.live(source)?;
        require(head == Head::opening(&terms)?)?;
        Ok((terms, dispute, head.allocation))
    }

    fn preview(&self, terms: &Terms, book: &Journal) -> Result<()> {
        if !book.turns().iter().any(|&tag| usize::from(tag) < MAX_LOTS) {
            return Ok(());
        }
        let tx = load_transaction().map_err(shape)?;
        let deps = tx.raw().cell_deps();
        for (slot, lot) in terms.lots.iter().enumerate() {
            let i = 2 * slot;
            for j in [i, i + 1] {
                require(deps.get(j).ok_or(RnaError::Shape)?.dep_type().as_slice() == [0])?;
            }
            require(pair(i, Source::CellDep, self.vault)? == lot.pair)?;
            let events = book.batch(slot)?;
            if events.is_empty() {
                continue;
            }
            let opening = Checkpoint::parse(&bytes::<CHECKPOINT_LEN>(i + 1, Source::CellDep)?)?;
            let ty = load_cell_type(i + 1, Source::CellDep)
                .map_err(shape)?
                .ok_or(RnaError::Pair)?;
            let args = RnaArgs::parse(&ty.args().raw_data())?;
            let point = deps.get(i + 1).ok_or(RnaError::Pair)?.out_point();
            preflight(
                &args,
                opening,
                events,
                point.as_slice().try_into().map_err(|_| RnaError::Shape)?,
                witness_index(slot) as u8,
            )?;
        }
        Ok(())
    }

    fn deliver(&self, terms: &Terms, body: Allocation, book: &Journal) -> Result<()> {
        for party in 0..2 {
            plain(party, Output, terms.owners[party], body.balances[party])?;
        }
        for (slot, lot) in terms.lots.iter().enumerate() {
            let i = 1 + slot * 2;
            let j = i + 1;
            let buyer = usize::from((body.beneficiaries >> slot) & 1);
            require(pair(i, Input, self.vault)? == lot.pair)?;
            let mut rna = cell(i + 1, Input)?;
            let events = book.batch(slot)?;
            if !events.is_empty() {
                let ty = load_cell_type(i + 1, Input)
                    .map_err(shape)?
                    .ok_or(RnaError::Pair)?;
                let args = RnaArgs::parse(&ty.args().raw_data())?;
                let opening = Checkpoint::parse(&bytes::<CHECKPOINT_LEN>(i + 1, Input)?)?;
                // The pinned Type runs the complete policy and any issuer
                // checks on this very same input witness. Here bind the
                // resulting bytes to the exact joint settlement.
                let final_state = events.replay(&args, opening, |_, _, _| Ok(()))?;
                rna.data = hash(&[&final_state.encode()]);
            }
            require(pair(j, Output, terms.owners[buyer])? == commitment(cell(i, Input)?, rna))?;
        }
        self.tail(1 + 2 * terms.lots.len(), Input)?;
        self.tail(2 + 2 * terms.lots.len(), Output)
    }

    pub(super) fn spend(&self, continues: bool) -> Result<()> {
        let (terms, disputing, prior) = self.live(Input)?;
        let mut buf = [0; MAX_CONTROL];
        let n = ckb_std::syscalls::load_witness(&mut buf, 0, 0, Input).map_err(shape)?;
        let raw = buf.get(..n).ok_or(RnaError::Shape)?;
        if continues {
            self.tail(1, Input)?;
            self.tail(1, Output)?;
        }
        if raw == [START] && !disputing && continues {
            let (next, challenge, head) = self.live(Output)?;
            return require(terms == next && challenge && head == prior);
        }
        let (op, sigs, control) = match raw {
            [PUBLISH, rest @ ..] if continues && rest.len() >= 129 => {
                (PUBLISH, &rest[..128], &rest[128..])
            }
            [CLOSE, rest @ ..] if !continues && rest.len() >= 129 => {
                (CLOSE, &rest[..128], &rest[128..])
            }
            [FINAL, rest @ ..] if disputing && !continues => (FINAL, &[][..], rest),
            _ => return Err(RnaError::Transition),
        };
        let (&count, turns) = control.split_first().ok_or(RnaError::Shape)?;
        require(usize::from(count) == turns.len())?;
        let book = Journal::from_parts(turns, |i| batch(witness_index(i), Input))?;
        let head = book.extend(&terms, prior)?;
        match op {
            PUBLISH => {
                let (next, challenge, target) = self.live(Output)?;
                require(
                    terms == next
                        && challenge
                        && target == head
                        && head.allocation.sequence > prior.allocation.sequence,
                )?;
                head.verify(&terms, &self.id, None, sigs)?;
                return self.preview(&terms, &book);
            }
            CLOSE => {
                let point = load_input_out_point(0, Input).map_err(shape)?;
                head.verify(
                    &terms,
                    &self.id,
                    Some(point.as_slice().try_into().map_err(|_| RnaError::Shape)?),
                    sigs,
                )?;
            }
            FINAL => {
                require(head == prior)?;
                let delay = relative_block_since(terms.delay).map_err(|_| RnaError::Transition)?;
                validate_relative_block_since(load_input_since(0, Input).map_err(shape)?, delay)
                    .map_err(|_| RnaError::Transition)?;
            }
            _ => return Err(RnaError::Encoding),
        }
        self.deliver(&terms, head.allocation, &book)
    }
}
