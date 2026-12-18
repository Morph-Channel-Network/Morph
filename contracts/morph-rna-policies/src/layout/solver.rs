//! Host-only reference producer. The verifier accepts any optimal matching
//! and feasible normalized prices, including solutions from other solvers.
extern crate alloc;
use super::*;
use alloc::{vec, vec::Vec};

impl LayoutPolicy {
    /// Return the successor preimage and certificate action for a published
    /// cost matrix. Uses the shortest augmenting path form of the Hungarian
    /// algorithm. Slot zero is a sentinel in the one-based working arrays.
    pub fn solve(matrix: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
        let (n, costs) = Self::matrix(matrix)?;
        let mut rows = [0i32; 32];
        let mut prices = [0i32; 32];
        let mut owner = [0usize; 32];
        for part in 1..=n {
            owner[0] = part;
            let mut parent = [0usize; 32];
            let mut slack = [i32::MAX; 32];
            let mut seen = [false; 32];
            let mut slot = 0;
            loop {
                seen[slot] = true;
                let i = owner[slot];
                let mut next = 0;
                for j in 1..=n {
                    if seen[j] {
                        continue;
                    }
                    let gap = i32::from(costs[(i - 1) * n + j - 1]) - rows[i] - prices[j];
                    if gap < slack[j] {
                        slack[j] = gap;
                        parent[j] = slot;
                    }
                    if slack[j] < slack[next] {
                        next = j;
                    }
                }
                let delta = slack[next];
                for j in 0..=n {
                    if seen[j] {
                        rows[owner[j]] += delta;
                        prices[j] -= delta;
                    } else {
                        slack[j] -= delta;
                    }
                }
                slot = next;
                if owner[slot] == 0 {
                    break;
                }
            }
            while slot != 0 {
                let previous = parent[slot];
                owner[slot] = owner[previous];
                slot = previous;
            }
        }
        let cost = u16::try_from(-prices[0]).map_err(|_| RnaError::Transition)?;
        let mut solution = vec![2, n as u8];
        solution.extend(state_root(matrix));
        solution.extend(cost.to_le_bytes());
        solution.resize(36 + n, 0);
        let mut proof = vec![2];
        for j in 1..=n {
            solution[36 + owner[j] - 1] = (j - 1) as u8;
            let v = i16::try_from(prices[j] - prices[1]).map_err(|_| RnaError::Transition)?;
            proof.extend(v.to_le_bytes());
        }
        Ok((solution, proof))
    }
}
