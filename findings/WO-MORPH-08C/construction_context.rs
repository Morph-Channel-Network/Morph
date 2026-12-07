//! Research-only construction context. No TestTool allocation or dependency
//! completion is used by OfflineContext. VM verification is a separate replay.
use super::*;
use ckb_types::packed::{Byte32, OutPoint, Script};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

pub(super) trait BuildContext {
    fn chain_id(&self) -> [u8; 32] {
        [1; 32]
    }
    fn authenticated_fixture_funding(&self) -> bool {
        false
    }
    fn funding_cell(&mut self, output: CellOutput, data: Bytes) -> OutPoint;
    fn deploy_cell(&mut self, data: Bytes) -> OutPoint;
    fn build_script_with_hash_type(
        &mut self,
        point: &OutPoint,
        hash_type: ScriptHashType,
        args: Bytes,
    ) -> Option<Script>;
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
    fn deploy_cell(&mut self, data: Bytes) -> OutPoint {
        Context::deploy_cell(self, data)
    }
    fn build_script_with_hash_type(
        &mut self,
        point: &OutPoint,
        hash_type: ScriptHashType,
        args: Bytes,
    ) -> Option<Script> {
        Context::build_script_with_hash_type(self, point, hash_type, args)
    }
    fn complete_tx(&mut self, tx: TransactionView) -> TransactionView {
        Context::complete_tx(self, tx)
    }
    fn get_cell(&self, point: &OutPoint) -> Option<(CellOutput, Bytes)> {
        Context::get_cell(self, point)
    }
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
    #[serde(default)]
    pub required_by_lifecycle: bool,
}
impl SeedCell {
    fn encode(kind: &str, point: &OutPoint, output: &CellOutput, data: &Bytes) -> Self {
        Self {
            kind: kind.into(),
            outpoint_hex: hex::encode(point.as_slice()),
            output_hex: hex::encode(output.as_slice()),
            data_hex: hex::encode(data),
            required_by_lifecycle: false,
        }
    }
    pub(super) fn decode(&self) -> (OutPoint, CellOutput, Bytes) {
        (
            OutPoint::from_slice(&hex::decode(&self.outpoint_hex).expect("seed outpoint hex"))
                .expect("seed outpoint"),
            CellOutput::from_slice(&hex::decode(&self.output_hex).expect("seed cell output hex"))
                .expect("seed cell output"),
            Bytes::from(hex::decode(&self.data_hex).expect("seed cell data hex")),
        )
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SeedContext {
    pub schema: String,
    pub cells: Vec<SeedCell>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub genesis_hash: Option<[u8; 32]>,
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
        Self {
            salt,
            supplied,
            recorded: Vec::new(),
            archive: HashMap::new(),
            code: HashMap::new(),
        }
    }
    fn seed(&mut self, kind: &str, output: CellOutput, data: Bytes) -> OutPoint {
        let ordinal = self.recorded.len();
        let (point, output, data) = if let Some(spec) = &self.supplied {
            let entry = spec
                .cells
                .get(ordinal)
                .expect("supplied seed context exhausted");
            let (point, supplied_output, supplied_data) = entry.decode();
            assert_eq!(entry.kind, kind, "seed kind at {ordinal}");
            authenticate_seed(
                kind,
                spec.genesis_hash.is_some(),
                &output,
                &data,
                &supplied_output,
                &supplied_data,
            )
            .unwrap_or_else(|error| panic!("seed {ordinal}: {error}"));
            (point, supplied_output, supplied_data)
        } else {
            let hash = blake2b256(&[
                b"MORPH_WO08C_OFFLINE_CELL_V1",
                &self.salt.to_le_bytes(),
                &(ordinal as u64).to_le_bytes(),
                kind.as_bytes(),
            ]);
            (OutPoint::new(hash.pack(), 0), output, data)
        };
        assert!(!self.archive.contains_key(&point), "duplicate seed point");
        self.recorded
            .push(SeedCell::encode(kind, &point, &output, &data));
        self.archive.insert(point.clone(), (output, data));
        point
    }
    pub(super) fn seed_context(&self) -> SeedContext {
        if let Some(spec) = &self.supplied {
            assert_eq!(
                spec.cells.len(),
                self.recorded.len(),
                "unused supplied seed entries"
            );
        }
        SeedContext {
            schema: "morph.wo_morph_08c.seed_context.v1".into(),
            cells: self.recorded.clone(),
            genesis_hash: self.supplied.as_ref().and_then(|spec| spec.genesis_hash),
        }
    }
}
fn authenticate_seed(
    kind: &str,
    native: bool,
    required_output: &CellOutput,
    required_data: &Bytes,
    actual_output: &CellOutput,
    actual_data: &Bytes,
) -> std::result::Result<(), &'static str> {
    if native && kind == "code" && required_data.starts_with(b"\x7fELF") {
        if !actual_data.starts_with(b"\x7fELF")
            || CellOutput::calc_data_hash(actual_data) != CellOutput::calc_data_hash(required_data)
        {
            return Err("deployment ELF identity mismatch");
        }
    } else if actual_output != required_output || actual_data != required_data {
        return Err("cell output or data mismatch");
    }
    Ok(())
}

#[cfg(test)]
mod native_context_tests {
    use super::*;

    fn cell(capacity: u64, lock: Script, type_script: Option<Script>) -> CellOutput {
        let mut builder = CellOutput::new_builder().capacity(capacity).lock(lock);
        if let Some(type_script) = type_script {
            builder = builder.type_(Some(type_script).pack());
        }
        builder.build()
    }

    #[test]
    fn native_funding_rejects_capacity_lock_type_and_data_mismatches() {
        let lock = Script::new_builder()
            .args(Bytes::from(vec![1; 20]).pack())
            .build();
        let type_script = Script::new_builder()
            .args(Bytes::from(vec![2; 20]).pack())
            .build();
        let expected = cell(10_000, lock.clone(), Some(type_script.clone()));
        let data = Bytes::new();
        assert!(authenticate_seed("funding", true, &expected, &data, &expected, &data).is_ok());
        assert!(
            authenticate_seed(
                "funding",
                true,
                &expected,
                &data,
                &cell(11_000, lock.clone(), Some(type_script.clone())),
                &data
            )
            .is_err()
        );
        assert!(
            authenticate_seed(
                "funding",
                true,
                &expected,
                &data,
                &cell(10_000, Script::default(), Some(type_script.clone())),
                &data
            )
            .is_err()
        );
        assert!(
            authenticate_seed(
                "funding",
                true,
                &expected,
                &data,
                &cell(10_000, lock, None),
                &data
            )
            .is_err()
        );
        assert!(
            authenticate_seed(
                "funding",
                true,
                &expected,
                &data,
                &expected,
                &Bytes::from_static(b"unexpected")
            )
            .is_err()
        );
    }

    #[test]
    fn native_deployment_requires_executable_elf_identity() {
        let code = Bytes::from_static(b"\x7fELF deployed-code");
        let changed = Bytes::from_static(b"\x7fELF changed-code");
        let required_output = cell(10_000, Script::default(), None);
        let actual_output = cell(20_000, Script::default(), None);
        assert!(
            authenticate_seed("code", true, &required_output, &code, &actual_output, &code).is_ok()
        );
        assert!(
            authenticate_seed(
                "code",
                true,
                &required_output,
                &code,
                &actual_output,
                &changed
            )
            .is_err()
        );
        assert!(
            authenticate_seed(
                "code",
                true,
                &required_output,
                &code,
                &actual_output,
                &Bytes::from_static(b"not-an-elf")
            )
            .is_err()
        );
    }

    #[test]
    fn native_system_code_dependencies_require_exact_cell_contents() {
        let system_code = Bytes::from_static(b"CKB system secp code");
        let required_output = cell(10_000, Script::default(), None);
        assert!(
            authenticate_seed(
                "code",
                true,
                &required_output,
                &system_code,
                &required_output,
                &system_code,
            )
            .is_ok()
        );
        assert!(
            authenticate_seed(
                "code",
                true,
                &required_output,
                &system_code,
                &cell(20_000, Script::default(), None),
                &system_code,
            )
            .is_err()
        );
        assert!(
            authenticate_seed(
                "code",
                true,
                &required_output,
                &system_code,
                &required_output,
                &Bytes::from_static(b"different system code"),
            )
            .is_err()
        );
    }
}

impl BuildContext for OfflineContext {
    fn chain_id(&self) -> [u8; 32] {
        self.supplied
            .as_ref()
            .and_then(|spec| spec.genesis_hash)
            .unwrap_or([1; 32])
    }
    fn authenticated_fixture_funding(&self) -> bool {
        true
    }
    fn funding_cell(&mut self, output: CellOutput, data: Bytes) -> OutPoint {
        self.seed("funding", output, data)
    }
    fn deploy_cell(&mut self, data: Bytes) -> OutPoint {
        let hash = CellOutput::calc_data_hash(&data);
        if let Some(point) = self.code.get(&hash) {
            return point.clone();
        }
        let capacity = ckb_types::core::Capacity::bytes(8 + 33 + data.len())
            .unwrap()
            .as_u64();
        let output = CellOutput::new_builder()
            .capacity(capacity)
            .lock(Script::default())
            .build();
        let point = self.seed("code", output, data);
        self.code.insert(hash, point.clone());
        point
    }
    fn build_script_with_hash_type(
        &mut self,
        point: &OutPoint,
        hash_type: ScriptHashType,
        args: Bytes,
    ) -> Option<Script> {
        // Bounded profile uses immutable Data/Data1 script identities only.
        assert!(matches!(
            hash_type,
            ScriptHashType::Data | ScriptHashType::Data1
        ));
        let (_, data) = self.archive.get(point)?;
        let code_hash = CellOutput::calc_data_hash(data);
        Some(
            Script::new_builder()
                .code_hash(code_hash)
                .hash_type(hash_type)
                .args(args.pack())
                .build(),
        )
    }
    fn complete_tx(&mut self, tx: TransactionView) -> TransactionView {
        // Preserve the protocol's explicit ordered Vault dependencies. Append
        // direct code deps in deterministic script-discovery order, never after signing.
        let mut deps: Vec<CellDep> = tx.cell_deps().into_iter().collect();
        let mut seen: HashSet<_> = deps.iter().map(CellDep::out_point).collect();
        assert_eq!(seen.len(), deps.len(), "duplicate explicit dependency");
        for dep in &deps {
            assert!(
                self.archive.contains_key(&dep.out_point()),
                "unresolved explicit dependency"
            );
        }
        let mut scripts = Vec::new();
        for input in tx.inputs().into_iter() {
            let (cell, _) = self
                .archive
                .get(&input.previous_output())
                .expect("unresolved construction input");
            scripts.push(cell.lock());
            if let Some(ty) = cell.type_().to_opt() {
                scripts.push(ty);
            }
        }
        for output in tx.outputs().into_iter() {
            if let Some(ty) = output.type_().to_opt() {
                scripts.push(ty);
            }
        }
        for script in scripts {
            assert!(
                matches!(script.hash_type().as_slice()[0], 0 | 2),
                "unsupported script hash type in offline profile"
            );
            let point = self
                .code
                .get(&script.code_hash())
                .expect("missing direct code deployment");
            if seen.insert(point.clone()) {
                deps.push(CellDep::new_builder().out_point(point.clone()).build());
            }
        }
        tx.as_advanced_builder().set_cell_deps(deps).build()
    }
    fn get_cell(&self, point: &OutPoint) -> Option<(CellOutput, Bytes)> {
        self.archive.get(point).cloned()
    }
    fn create_cell_with_out_point(&mut self, point: OutPoint, output: CellOutput, data: Bytes) {
        // The constructor retains an archive because template construction is
        // not part of the final chain. Actual live-cell rules are replayed separately.
        if let Some(existing) = self.archive.get(&point) {
            assert_eq!(existing, &(output, data), "conflicting derived outpoint");
        } else {
            self.archive.insert(point, (output, data));
        }
    }
    fn verify_candidate(&self, _: &TransactionView, _: u64) -> Option<u64> {
        None
    }
}
