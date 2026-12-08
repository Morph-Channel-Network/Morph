// Independent structural checks over serialized CKB transaction data and caller-resolved cells.
// Script execution, signatures, chain liveness, and consensus since are separate checks.
use ckb_types::{
    bytes::Bytes,
    core::{Capacity, TransactionView},
    packed::{CellOutput, OutPoint, Transaction},
    prelude::*,
};
use std::collections::{HashMap, HashSet};

/// Check the bounded profile's relative-block `since` against the inclusion
/// height of each consumed cell. Heights must come from an authenticated chain
/// view; script execution alone cannot establish maturity.
pub fn verify_relative_block_maturity<F>(
    tx: &TransactionView,
    candidate_height: u64,
    mut confirmed_height: F,
) -> Result<(), String>
where
    F: FnMut(&OutPoint) -> Option<u64>,
{
    const RELATIVE: u64 = 1 << 63;
    const VALUE_MASK: u64 = 0x00ff_ffff_ffff_ffff;
    for input in tx.inputs().into_iter() {
        let since: u64 = input.since().unpack();
        if since == 0 {
            continue;
        }
        if since & !VALUE_MASK != RELATIVE {
            return Err("unsupported since: expected relative block number".into());
        }
        let origin = confirmed_height(&input.previous_output())
            .ok_or("missing input confirmation height")?;
        let required = origin
            .checked_add(since & VALUE_MASK)
            .ok_or("relative maturity height overflow")?;
        if candidate_height < required {
            return Err("input has not reached relative block maturity".into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod maturity_tests {
    use super::*;
    use ckb_types::{core::TransactionBuilder, packed::CellInput};

    #[test]
    fn relative_blocks_require_authenticated_origin_and_maturity() {
        let point = OutPoint::new([7u8; 32].pack(), 0);
        let input = CellInput::new(point, (1u64 << 63) | 20);
        let tx = TransactionBuilder::default().input(input).build();
        assert!(verify_relative_block_maturity(&tx, 119, |_| Some(100)).is_err());
        assert!(verify_relative_block_maturity(&tx, 120, |_| Some(100)).is_ok());
        assert!(verify_relative_block_maturity(&tx, 120, |_| None).is_err());
        assert!(verify_relative_block_maturity(&tx, u64::MAX, |_| Some(u64::MAX)).is_err());
    }
}

/// Synthetic live cells plus the outputs of previously accepted transactions.
/// Applying a transaction consumes its inputs, preventing accidental reuse and
/// ensuring that all generated descendants refer to actual transaction hashes.
#[derive(Default)]
pub struct LifecycleCells {
    live: HashMap<OutPoint, (CellOutput, Bytes)>,
    dependencies: HashMap<OutPoint, (CellOutput, Bytes)>,
    known: HashSet<OutPoint>,
}

impl LifecycleCells {
    pub fn insert_funding(
        &mut self,
        point: OutPoint,
        output: CellOutput,
        data: Bytes,
    ) -> Result<(), String> {
        check_occupied(&output, &data)?;
        if !self.known.insert(point.clone()) {
            return Err("duplicate synthetic outpoint".into());
        }
        self.live.insert(point, (output, data));
        Ok(())
    }

    pub fn insert_dependency(
        &mut self,
        point: OutPoint,
        output: CellOutput,
        data: Bytes,
    ) -> Result<(), String> {
        check_occupied(&output, &data)?;
        if !self.known.insert(point.clone()) {
            return Err("duplicate synthetic outpoint".into());
        }
        self.dependencies.insert(point, (output, data));
        Ok(())
    }

    /// Validate before mutating the ledger, and require the caller's expected fee.
    pub fn apply(&mut self, packed: &[u8], expected_fee: u64) -> Result<TransactionView, String> {
        let (tx, fee) = verify_resolved(packed, |point| {
            self.live
                .get(point)
                .or_else(|| self.dependencies.get(point))
                .cloned()
        })?;
        if fee != expected_fee {
            return Err(format!(
                "unexpected fee: expected {expected_fee}, got {fee}"
            ));
        }
        if tx.inputs().is_empty() || tx.outputs().is_empty() || !tx.header_deps().is_empty() {
            return Err("unsupported transaction shape in bounded offline lifecycle".into());
        }
        let mut input_points = HashSet::new();
        let mut executed_scripts = Vec::new();
        for input in tx.inputs().into_iter() {
            let point = input.previous_output();
            let (output, _) = self
                .live
                .get(&point)
                .ok_or("input is not a live funding or lifecycle cell")?;
            input_points.insert(point);
            executed_scripts.push(output.lock());
            if let Some(ty) = output.type_().to_opt() {
                executed_scripts.push(ty);
            }
        }
        for output in tx.outputs().into_iter() {
            if let Some(ty) = output.type_().to_opt() {
                executed_scripts.push(ty);
            }
        }
        // This synthetic profile has direct immutable-code dependencies only.
        // Live Vault deps are legitimate, but never count as executable code.
        let mut dep_points = HashSet::new();
        let mut code_hashes = HashSet::new();
        for dep in tx.cell_deps().into_iter() {
            let point = dep.out_point();
            if dep.dep_type().as_slice()[0] != 0
                || !dep_points.insert(point.clone())
                || input_points.contains(&point)
            {
                return Err("unsupported, duplicate, or consumed dependency".into());
            }
            if let Some((_, data)) = self.dependencies.get(&point) {
                code_hashes.insert(CellOutput::calc_data_hash(data));
            } else if !self.live.contains_key(&point) {
                return Err("dependency is not live".into());
            }
        }
        for script in executed_scripts {
            if !matches!(script.hash_type().as_slice()[0], 0 | 2)
                || !code_hashes.contains(&script.code_hash())
            {
                return Err(
                    "executed script does not match an explicit immutable code dependency".into(),
                );
            }
        }
        let mut created = Vec::new();
        for (index, (output, data)) in tx
            .outputs()
            .into_iter()
            .zip(tx.outputs_data().into_iter())
            .enumerate()
        {
            let index = u32::try_from(index).map_err(|_| "output index overflow")?;
            let point = OutPoint::new(tx.hash(), index);
            if self.known.contains(&point) {
                return Err("output outpoint already exists".into());
            }
            created.push((point, (output, data.raw_data())));
        }
        for input in tx.inputs().into_iter() {
            self.live.remove(&input.previous_output());
        }
        self.known
            .extend(created.iter().map(|(point, _)| point.clone()));
        self.live.extend(created);
        Ok(tx)
    }
}

fn check_occupied(output: &CellOutput, data: &Bytes) -> Result<(), String> {
    let capacity: u64 = output.capacity().unpack();
    let occupied = output
        .occupied_capacity(Capacity::bytes(data.len()).map_err(|e| format!("{e}"))?)
        .map_err(|e| format!("{e}"))?
        .as_u64();
    if capacity < occupied {
        return Err("cell below occupied capacity".into());
    }
    Ok(())
}

pub fn verify_resolved<F>(packed: &[u8], mut resolve: F) -> Result<(TransactionView, u64), String>
where
    F: FnMut(&OutPoint) -> Option<(CellOutput, Bytes)>,
{
    let tx = Transaction::from_slice(packed)
        .map_err(|e| format!("invalid packed transaction: {e}"))?
        .into_view();
    if tx.outputs().len() != tx.outputs_data().len() {
        return Err("output/data count mismatch".into());
    }
    let mut seen = HashSet::new();
    let mut total_in = 0u64;
    for input in tx.inputs().into_iter() {
        let point = input.previous_output();
        if !seen.insert(point.clone()) {
            return Err("duplicate input".into());
        }
        let (cell, _) = resolve(&point).ok_or_else(|| "unresolved input".to_owned())?;
        let capacity: u64 = cell.capacity().unpack();
        total_in = total_in
            .checked_add(capacity)
            .ok_or_else(|| "input capacity overflow".to_owned())?;
    }
    for dep in tx.cell_deps().into_iter() {
        if resolve(&dep.out_point()).is_none() {
            return Err("unresolved cell dependency".into());
        }
    }
    let mut total_out = 0u64;
    for (output, data) in tx.outputs().into_iter().zip(tx.outputs_data().into_iter()) {
        let capacity: u64 = output.capacity().unpack();
        let occupied = output
            .occupied_capacity(Capacity::bytes(data.raw_data().len()).map_err(|e| format!("{e}"))?)
            .map_err(|e| format!("{e}"))?
            .as_u64();
        if capacity < occupied {
            return Err("output below occupied capacity".into());
        }
        total_out = total_out
            .checked_add(capacity)
            .ok_or_else(|| "output capacity overflow".to_owned())?;
    }
    let fee = total_in
        .checked_sub(total_out)
        .ok_or_else(|| "outputs exceed inputs".to_owned())?;
    Ok((tx, fee))
}
