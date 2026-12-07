//! Research-only construction context. No TestTool allocation or dependency
//! completion is used by OfflineContext. VM verification is a separate replay.
use super::*;
use ckb_types::packed::{Byte32, OutPoint, Script};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

pub(super) trait BuildContext {
    fn funding_cell(&mut self, output: CellOutput, data: Bytes) -> OutPoint;
    fn deploy_cell(&mut self, data: Bytes) -> OutPoint;
    fn build_script_with_hash_type(&mut self, point: &OutPoint, hash_type: ScriptHashType, args: Bytes) -> Option<Script>;
    fn complete_tx(&mut self, tx: TransactionView) -> TransactionView;
    fn get_cell(&self, point: &OutPoint) -> Option<(CellOutput, Bytes)>;
    fn create_cell_with_out_point(&mut self, point: OutPoint, output: CellOutput, data: Bytes);
    // Only the existing VM test context performs inline verification. The
    // standalone producer MUST independently replay its serialized bundle.
    fn verify_candidate(&self, tx: &TransactionView, max_cycles: u64) -> Option<u64>;
}

impl BuildContext for Context {
    fn funding_cell(&mut self, output: CellOutput, data: Bytes) -> OutPoint {
        super::test_research_cell(self, output, data)
    }
    fn deploy_cell(&mut self, data: Bytes) -> OutPoint { Context::deploy_cell(self, data) }
    fn build_script_with_hash_type(&mut self, point: &OutPoint, hash_type: ScriptHashType, args: Bytes) -> Option<Script> {
        Context::build_script_with_hash_type(self, point, hash_type, args)
    }
    fn complete_tx(&mut self, tx: TransactionView) -> TransactionView { Context::complete_tx(self, tx) }
    fn get_cell(&self, point: &OutPoint) -> Option<(CellOutput, Bytes)> { Context::get_cell(self, point) }
    fn create_cell_with_out_point(&mut self, point: OutPoint, output: CellOutput, data: Bytes) {
        Context::create_cell_with_out_point(self, point, output, data);
    }
    fn verify_candidate(&self, tx: &TransactionView, max_cycles: u64) -> Option<u64> {
        Some(Context::verify_tx(self, tx, max_cycles).expect("fixture VM verification"))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct SeedCell {
    pub kind: String,
    pub outpoint_hex: String,
    pub output_hex: String,
    pub data_hex: String,
}
impl SeedCell {
    fn encode(kind: &str, point: &OutPoint, output: &CellOutput, data: &Bytes) -> Self {
        Self { kind: kind.into(), outpoint_hex: hex::encode(point.as_slice()), output_hex: hex::encode(output.as_slice()), data_hex: hex::encode(data) }
    }
    pub(super) fn decode(&self) -> (OutPoint, CellOutput, Bytes) {
        (OutPoint::from_slice(&hex::decode(&self.outpoint_hex).expect("seed outpoint hex")).expect("seed outpoint"),
        CellOutput::from_slice(&hex::decode(&self.output_hex).expect("seed cell output hex")).expect("seed cell output"),
        Bytes::from(hex::decode(&self.data_hex).expect("seed cell data hex")))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SeedContext {
    pub schema: String,
    pub cells: Vec<SeedCell>,
}

pub(super) struct OfflineContext {
    salt: u64,
    supplied: Option<SeedContext>,
    recorded: Vec<SeedCell>,
    archive: HashMap<OutPoint, (CellOutput, Bytes)>,
    code: HashMap<Byte32, OutPoint>,
}
impl OfflineContext {
    pub(super) fn new(salt: u64, supplied: Option<SeedContext>) -> Self {
        if let Some(spec) = &supplied {
            assert_eq!(spec.schema, "morph.wo_morph_08c.seed_context.v1");
        }
        Self { salt, supplied, recorded: Vec::new(), archive: HashMap::new(), code: HashMap::new() }
    }
    fn seed(&mut self, kind: &str, output: CellOutput, data: Bytes) -> OutPoint {
        let ordinal = self.recorded.len();
        let point = if let Some(spec) = &self.supplied {
            let entry = spec.cells.get(ordinal).expect("supplied seed context exhausted");
            let (point, supplied_output, supplied_data) = entry.decode();
            assert_eq!(entry.kind, kind, "seed kind at {ordinal}");
            assert_eq!(supplied_output, output, "seed output at {ordinal}");
            assert_eq!(supplied_data, data, "seed data at {ordinal}");
            point
        } else {
            let hash = blake2b256(&[b"MORPH_WO08C_OFFLINE_CELL_V1", &self.salt.to_le_bytes(), &(ordinal as u64).to_le_bytes(), kind.as_bytes()]);
            OutPoint::new(hash.pack(), 0)
        };
        assert!(!self.archive.contains_key(&point), "duplicate seed point");
        self.recorded.push(SeedCell::encode(kind, &point, &output, &data));
        self.archive.insert(point.clone(), (output, data));
        point
    }
    pub(super) fn seed_context(&self) -> SeedContext {
        if let Some(spec) = &self.supplied {
            assert_eq!(spec.cells.len(), self.recorded.len(), "unused supplied seed entries");
        }
        SeedContext { schema: "morph.wo_morph_08c.seed_context.v1".into(), cells: self.recorded.clone() }
    }
}
impl BuildContext for OfflineContext {
    fn funding_cell(&mut self, output: CellOutput, data: Bytes) -> OutPoint { self.seed("funding", output, data) }
    fn deploy_cell(&mut self, data: Bytes) -> OutPoint {
        let hash = CellOutput::calc_data_hash(&data);
        if let Some(point) = self.code.get(&hash) { return point.clone(); }
        let capacity = ckb_types::core::Capacity::bytes(8 + 33 + data.len()).unwrap().as_u64();
        let output = CellOutput::new_builder().capacity(capacity).lock(Script::default()).build();
        let point = self.seed("code", output, data);
        self.code.insert(hash, point.clone());
        point
    }
    fn build_script_with_hash_type(&mut self, point: &OutPoint, hash_type: ScriptHashType, args: Bytes) -> Option<Script> {
        // Bounded profile uses immutable Data/Data1 script identities only.
        assert!(matches!(hash_type, ScriptHashType::Data | ScriptHashType::Data1));
        let (_, data) = self.archive.get(point)?;
        let code_hash = CellOutput::calc_data_hash(data);
        Some(Script::new_builder().code_hash(code_hash).hash_type(hash_type).args(args.pack()).build())
    }
    fn complete_tx(&mut self, tx: TransactionView) -> TransactionView {
        // Preserve the protocol's explicit ordered Vault dependencies. Append
        // direct code deps in deterministic script-discovery order, never after signing.
        let mut deps: Vec<CellDep> = tx.cell_deps().into_iter().collect();
        let mut seen: HashSet<_> = deps.iter().map(CellDep::out_point).collect();
        assert_eq!(seen.len(), deps.len(), "duplicate explicit dependency");
        for dep in &deps { assert!(self.archive.contains_key(&dep.out_point()), "unresolved explicit dependency"); }
        let mut scripts = Vec::new();
        for input in tx.inputs().into_iter() {
            let (cell, _) = self.archive.get(&input.previous_output()).expect("unresolved construction input");
            scripts.push(cell.lock());
            if let Some(ty) = cell.type_().to_opt() { scripts.push(ty); }
        }
        for output in tx.outputs().into_iter() {
            if let Some(ty) = output.type_().to_opt() { scripts.push(ty); }
        }
        for script in scripts {
            assert!(matches!(script.hash_type().as_slice()[0], 0 | 2), "unsupported script hash type in offline profile");
            let point = self.code.get(&script.code_hash()).expect("missing direct code deployment");
            if seen.insert(point.clone()) { deps.push(CellDep::new_builder().out_point(point.clone()).build()); }
        }
        tx.as_advanced_builder().set_cell_deps(deps).build()
    }
    fn get_cell(&self, point: &OutPoint) -> Option<(CellOutput, Bytes)> { self.archive.get(point).cloned() }
    fn create_cell_with_out_point(&mut self, point: OutPoint, output: CellOutput, data: Bytes) {
        // The constructor retains an archive because template construction is
        // not part of the final chain. Actual live-cell rules are replayed separately.
        if let Some(existing) = self.archive.get(&point) {
            assert_eq!(existing, &(output, data), "conflicting derived outpoint");
        } else { self.archive.insert(point, (output, data)); }
    }
    fn verify_candidate(&self, _: &TransactionView, _: u64) -> Option<u64> { None }
}
