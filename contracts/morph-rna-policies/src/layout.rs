//! A manufacturing blueprint assigns each part to one distinct slot.
//! The author publishes a cost matrix. An external optimizer returns a
//! permutation and a dual certificate. The policy never runs the solver.
use morph_script_common::rna::{
    Checkpoint, Event, Hash, Policy, Result, RnaArgs, RnaError, state_root,
};

#[cfg(not(target_arch = "riscv64"))]
mod solver;

pub struct LayoutPolicy;

impl LayoutPolicy {
    pub const EMPTY: [u8; 1] = [0];

    fn matrix(bytes: &[u8]) -> Result<(usize, &[u8])> {
        // 2 + 31^2 bytes fits the existing 1024-byte state field.
        match bytes {
            [1, n @ 2..=31, costs @ ..] if costs.len() == usize::from(*n).pow(2) => {
                Ok((usize::from(*n), costs))
            }
            _ => Err(RnaError::Encoding),
        }
    }

    fn publish(before: &[u8], after: &[u8]) -> Result<()> {
        Self::matrix(after)?;
        match before {
            [0] => Ok(()),
            [2, n @ 2..=31, body @ ..]
                if body.len() == 34 + usize::from(*n) && body[..32] != state_root(after) =>
            {
                Ok(())
            }
            _ => Err(RnaError::Transition),
        }
    }

    fn certify(before: &[u8], after: &[u8], proof: &[u8]) -> Result<()> {
        let (n, costs) = Self::matrix(before)?;
        if after.len() != 36 + n
            || after[0] != 2
            || usize::from(after[1]) != n
            || after[2..34] != state_root(before)
            || proof.len() != 2 * n
        {
            return Err(RnaError::Encoding);
        }
        let mut prices = [0i32; 31];
        for (j, p) in proof.chunks_exact(2).enumerate() {
            prices[j] = i32::from(i16::from_le_bytes([p[0], p[1]]));
        }
        // Fix the additive constant. Use i32 even for extreme i16 witnesses.
        if prices[0] != 0 {
            return Err(RnaError::Encoding);
        }
        let mut used = 0u32;
        let mut total = 0u16;
        for (row, &column) in costs.chunks_exact(n).zip(&after[36..]) {
            let k = usize::from(column);
            if k >= n || used & (1 << k) != 0 {
                return Err(RnaError::Transition);
            }
            used |= 1 << k;
            // The chosen edge is tight by construction. Feasibility on
            // every edge gives a lower bound attained by this permutation.
            let u = i32::from(row[k]) - prices[k];
            if row
                .iter()
                .enumerate()
                .any(|(j, &c)| u + prices[j] > i32::from(c))
            {
                return Err(RnaError::Transition);
            }
            total += u16::from(row[k]); // at most 31 * 255
        }
        if after[34..36] != total.to_le_bytes() {
            return Err(RnaError::Transition);
        }
        Ok(())
    }
}

impl Policy for LayoutPolicy {
    fn initial(_: &RnaArgs) -> Hash {
        state_root(&Self::EMPTY)
    }

    fn validate(_: &RnaArgs, _: Checkpoint, event: Event<'_>) -> Result<()> {
        match event.action {
            [1] => Self::publish(event.before, event.after),
            [2, proof @ ..] => Self::certify(event.before, event.after, proof),
            _ => Err(RnaError::Encoding),
        }
    }
}
