//! Two-party authenticated linked lifecycle for the isolated WO-MORPH-03B CKB-VM profile.
use ckb_testtool::{
    builtin::ALWAYS_SUCCESS,
    ckb_types::{
        bytes::Bytes,
        core::{DepType, ScriptHashType, TransactionBuilder, TransactionView},
        packed::{CellDep, CellInput, CellOutput, OutPoint, Script, WitnessArgs},
        prelude::*,
    },
    context::Context,
};
use k256::ecdsa::signature::hazmat::PrehashSigner;
use k256::ecdsa::{Signature, SigningKey};
use morph_script_common::{
    atomic_factory::{
        AtomicFactoryState, PHASE_INITIAL_RECOVERY, PHASE_PUBLISHED, TWO_PARTY_CERT_LEN,
    },
    blake2b256,
    multi_asset::multi_asset_occupied_capacity,
};
use std::{fs, io::Read};

const CKB: u64 = 100_000_000;
const MAX_CYCLES: u64 = 50_000_000;
const FEE_DOMAIN: &[u8] = b"CKB_MORPH_EXPERIMENTAL_ATOMIC_FACTORY_FEE_V1";
const STATE_CAPACITY: u64 = 766 * CKB;
const VAULT_CAPACITY: u64 = 400 * CKB;
const CHALLENGE_BLOCKS: u64 = 10;
const FEE_INPUT_CAPACITY: u64 = 200 * CKB;

#[derive(Clone)]
struct Member {
    key: SigningKey,
    id: [u8; 32],
    pubkey: [u8; 33],
    payout: Script,
}
struct Fixture {
    ctx: Context,
    always_dep: OutPoint,
    state_dep: OutPoint,
    vault_dep: OutPoint,
    fee_key: SigningKey,
    fee_lock: Script,
    members: Vec<Member>,
    carrier: Script,
    decoy: OutPoint,
    funding: OutPoint,
    fees: Vec<OutPoint>,
    state_type: Option<Script>,
    vault_lock: Option<Script>,
    state_point: Option<OutPoint>,
    vault_point: Option<OutPoint>,
    state_data: Vec<u8>,
    type_hash: [u8; 32],
    vault_code_hash: [u8; 32],
    carrier_capacity: u64,
    root_allocations: [u64; 2],
}
#[derive(Clone, Copy)]
enum RootTamper {
    None,
    BadAnchor,
    CounterfeitVault,
    ChangedContext,
    MissingSignature,
    InvalidSignature,
    ActivePhase,
    UnderfundedPayout,
    SubstitutedPayoutScript,
    UnderfundedState,
}

fn key() -> SigningKey {
    let mut source = fs::File::open("/dev/urandom").expect("OS CSPRNG is available on Linux");
    loop {
        let mut bytes = [0u8; 32];
        source.read_exact(&mut bytes).expect("read OS entropy");
        if let Ok(key) = SigningKey::from_slice(&bytes) {
            return key;
        }
    }
}
fn pubkey(key: &SigningKey) -> [u8; 33] {
    let point = key.verifying_key().to_sec1_point(true);
    let mut raw = [0u8; 33];
    raw.copy_from_slice(point.as_bytes());
    raw
}
fn hash32(raw: &[u8]) -> [u8; 32] {
    let mut out = [0; 32];
    out.copy_from_slice(raw);
    out
}
fn sig64(key: &SigningKey, digest: &[u8; 32]) -> [u8; 64] {
    let sig: Signature = key.sign_prehash(digest).unwrap();
    let mut out = [0; 64];
    out.copy_from_slice(sig.to_bytes().as_ref());
    out
}
fn default_witness() -> Bytes {
    WitnessArgs::new_builder().build().as_bytes()
}
fn always_lock(ctx: &mut Context, dep: &OutPoint, args: Vec<u8>) -> Script {
    ctx.build_script_with_hash_type(dep, ScriptHashType::Data1, Bytes::from(args))
        .unwrap()
}
fn output(lock: Script, capacity: u64, type_script: Option<Script>) -> CellOutput {
    CellOutput::new_builder()
        .capacity(capacity)
        .lock(lock)
        .type_(type_script.pack())
        .build()
}
fn ckb_output(lock: Script, capacity: u64) -> CellOutput {
    output(lock, capacity, None)
}
fn to_packed_data(data: &[u8]) -> ckb_testtool::ckb_types::packed::Bytes {
    Bytes::copy_from_slice(data).pack()
}
fn empty_data() -> ckb_testtool::ckb_types::packed::Bytes {
    Bytes::new().pack()
}

impl Fixture {
    fn new() -> Self {
        let mut ctx = Context::default();
        let always_dep = ctx.deploy_cell(ALWAYS_SUCCESS.clone());
        let state_bin: Bytes = fs::read(std::env::var("STATE_ELF").unwrap())
            .unwrap()
            .into();
        let vault_bin: Bytes = fs::read(std::env::var("VAULT_ELF").unwrap())
            .unwrap()
            .into();
        let fee_bin: Bytes = fs::read(std::env::var("FEE_ELF").unwrap()).unwrap().into();
        let state_dep = ctx.deploy_cell(state_bin);
        let vault_dep = ctx.deploy_cell(vault_bin);
        let fee_dep = ctx.deploy_cell(fee_bin);
        let fee_key = key();
        let fee_lock = ctx
            .build_script_with_hash_type(
                &fee_dep,
                ScriptHashType::Data1,
                Bytes::from(pubkey(&fee_key).to_vec()),
            )
            .unwrap();
        let mut members = vec![
            {
                let k = key();
                let payout = always_lock(&mut ctx, &always_dep, vec![31; 20]);
                Member {
                    key: k.clone(),
                    id: hash32(payout.calc_script_hash().as_slice()),
                    pubkey: pubkey(&k),
                    payout,
                }
            },
            {
                let k = key();
                let payout = always_lock(&mut ctx, &always_dep, vec![32; 20]);
                Member {
                    key: k.clone(),
                    id: hash32(payout.calc_script_hash().as_slice()),
                    pubkey: pubkey(&k),
                    payout,
                }
            },
        ];
        members.sort_by_key(|m| m.id);
        let carrier = always_lock(&mut ctx, &always_dep, vec![90; 20]);
        let decoy = ctx.create_cell(ckb_output(carrier.clone(), VAULT_CAPACITY), Bytes::new());
        let funding = ctx.create_cell(ckb_output(fee_lock.clone(), 2_000 * CKB), Bytes::new());
        let fees = (0..5)
            .map(|_| {
                ctx.create_cell(
                    ckb_output(fee_lock.clone(), FEE_INPUT_CAPACITY),
                    Bytes::new(),
                )
            })
            .collect();
        Self {
            ctx,
            always_dep,
            state_dep,
            vault_dep,
            fee_key,
            fee_lock,
            members,
            carrier,
            decoy,
            funding,
            fees,
            state_type: None,
            vault_lock: None,
            state_point: None,
            vault_point: None,
            state_data: Vec::new(),
            type_hash: [0; 32],
            vault_code_hash: [0; 32],
            carrier_capacity: STATE_CAPACITY,
            root_allocations: [200 * CKB, 200 * CKB],
        }
    }

    fn state_args(&self, anchor: [u8; 32], tamper: RootTamper) -> [u8; 32] {
        let mut args = anchor;
        if matches!(tamper, RootTamper::BadAnchor) {
            args[0] ^= 0x80;
        }
        args
    }
    fn build_context(&mut self, anchor: [u8; 32], tamper: RootTamper) {
        let args = self.state_args(anchor, tamper);
        let state_type = self
            .ctx
            .build_script_with_hash_type(
                &self.state_dep,
                ScriptHashType::Data1,
                Bytes::copy_from_slice(&args),
            )
            .unwrap();
        let type_hash = hash32(state_type.calc_script_hash().as_slice());
        let vault_lock = self
            .ctx
            .build_script_with_hash_type(
                &self.vault_dep,
                ScriptHashType::Data1,
                Bytes::copy_from_slice(&type_hash),
            )
            .unwrap();
        self.type_hash = type_hash;
        self.vault_code_hash = hash32(vault_lock.code_hash().as_slice());
        self.state_type = Some(state_type);
        self.vault_lock = Some(vault_lock);
    }
    fn state_lock(&mut self) -> Script {
        self.ctx
            .build_script_with_hash_type(
                &self.always_dep,
                ScriptHashType::Data1,
                Bytes::copy_from_slice(&self.type_hash),
            )
            .unwrap()
    }
    fn encode_state(
        &mut self,
        phase: u8,
        number: u64,
        allocations: [u64; 2],
        vault_point: &[u8],
        cert: &[u8],
    ) -> Vec<u8> {
        assert_eq!(cert.len(), TWO_PARTY_CERT_LEN);
        let mut raw = Vec::new();
        raw.extend_from_slice(b"MORPHX05");
        raw.extend_from_slice(&2u16.to_le_bytes());
        raw.push(phase);
        raw.push(2);
        raw.extend_from_slice(&CHALLENGE_BLOCKS.to_le_bytes());
        raw.extend_from_slice(&self.carrier_capacity.to_le_bytes());
        for member in &self.members {
            raw.extend_from_slice(&member.id);
            raw.extend_from_slice(&member.pubkey);
        }
        for member in &self.members {
            assert_eq!(member.payout.as_slice().len(), 73);
            raw.extend_from_slice(member.payout.as_slice());
        }
        assert!(vault_point.is_empty() || vault_point.len() == 36);
        if vault_point.is_empty() {
            raw.extend_from_slice(&[0; 36]);
        } else {
            raw.extend_from_slice(vault_point);
        }
        raw.extend_from_slice(&number.to_le_bytes());
        raw.extend_from_slice(&allocations[0].to_le_bytes());
        raw.extend_from_slice(&allocations[1].to_le_bytes());
        raw.extend_from_slice(&(TWO_PARTY_CERT_LEN as u16).to_le_bytes());
        raw.extend_from_slice(cert);
        assert_eq!(raw.len(), 628);
        raw
    }
    fn signed_state(
        &mut self,
        phase: u8,
        number: u64,
        allocations: [u64; 2],
        vault_point: &[u8],
    ) -> Vec<u8> {
        let placeholder = vec![0; TWO_PARTY_CERT_LEN];
        let unsigned = self.encode_state(phase, number, allocations, vault_point, &placeholder);
        let state = AtomicFactoryState::parse(&unsigned).unwrap();
        let state_type = self.state_type.as_ref().unwrap();
        let anchor = hash32(state_type.args().raw_data().as_ref());
        let deployment_hash = hash32(state_type.code_hash().as_slice());
        let vault_lock_hash = hash32(self.vault_lock.as_ref().unwrap().calc_script_hash().as_slice());
        let digest = state.certificate_digest(
            &anchor,
            &deployment_hash,
            &self.type_hash,
            &self.vault_code_hash,
            &vault_lock_hash,
        );
        let mut cert = Vec::new();
        cert.extend_from_slice(&1u16.to_le_bytes());
        cert.extend_from_slice(&[2, 2]);
        for member in &self.members {
            cert.extend_from_slice(&member.id);
            cert.extend_from_slice(&member.pubkey);
            cert.extend_from_slice(&sig64(&member.key, &digest));
        }
        self.encode_state(phase, number, allocations, vault_point, &cert)
    }
    fn build_root(&mut self, tamper: RootTamper) -> TransactionView {
        let input = CellInput::new_builder()
            .previous_output(self.funding.clone())
            .build();
        let anchor = blake2b256(&[input.as_slice(), &0u64.to_le_bytes()]);
        self.build_context(anchor, tamper);
        let root_allocations = if matches!(tamper, RootTamper::UnderfundedPayout) {
            [1 * CKB, 399 * CKB]
        } else {
            self.root_allocations
        };
        let mut state_data = self.signed_state(PHASE_INITIAL_RECOVERY, 0, root_allocations, &[]);
        match tamper {
            RootTamper::ChangedContext => {
                let offset = 12;
                state_data[offset] ^= 1;
            }
            RootTamper::MissingSignature => {
                let len_offset = state_data.len() - TWO_PARTY_CERT_LEN - 2;
                state_data[len_offset..len_offset + 2].copy_from_slice(&0u16.to_le_bytes());
            }
            RootTamper::InvalidSignature => {
                let last = state_data.len() - 1;
                state_data[last] ^= 0x40;
            }
            RootTamper::ActivePhase => {
                state_data[10] = 2;
            }
            RootTamper::SubstitutedPayoutScript => {
                state_data[158] ^= 1;
            }
            RootTamper::UnderfundedPayout => {}
            _ => {}
        }
        let state_type = self.state_type.as_ref().unwrap().clone();
        let state_lock = self.state_lock();
        let vault_lock = self.vault_lock.as_ref().unwrap().clone();
        let vault_output_lock = if matches!(tamper, RootTamper::CounterfeitVault) {
            always_lock(&mut self.ctx, &self.always_dep.clone(), vec![88; 20])
        } else {
            vault_lock
        };
        let change = 399 * CKB;
        let state_capacity = if matches!(tamper, RootTamper::UnderfundedState) {
            STATE_CAPACITY - 1
        } else {
            STATE_CAPACITY
        };
        let outputs = vec![
            output(state_lock, state_capacity, Some(state_type)),
            ckb_output(vault_output_lock, VAULT_CAPACITY),
            ckb_output(self.fee_lock.clone(), change),
        ];
        let data = vec![to_packed_data(&state_data), empty_data(), empty_data()];
        self.state_data = state_data;
        let builder = TransactionBuilder::default()
            .input(input)
            .set_outputs(outputs)
            .set_outputs_data(data)
            .set_witnesses(vec![default_witness().pack()]);
        let completed = self.ctx.complete_tx(builder.build());
        self.with_fee_signature(
            completed,
            0,
            &self.funding.clone(),
            vec![default_witness().pack()],
        )
    }
    fn with_fee_signature(
        &self,
        tx: TransactionView,
        input_index: usize,
        point: &OutPoint,
        mut witnesses: Vec<ckb_testtool::ckb_types::packed::Bytes>,
    ) -> TransactionView {
        let digest = blake2b256(&[FEE_DOMAIN, tx.hash().as_slice(), point.as_slice()]);
        let signature = sig64(&self.fee_key, &digest);
        let witness = WitnessArgs::new_builder()
            .input_type(Some(Bytes::copy_from_slice(&signature)).pack())
            .build();
        while witnesses.len() <= input_index {
            witnesses.push(default_witness().pack());
        }
        witnesses[input_index] = witness.as_bytes().pack();
        tx.as_advanced_builder().set_witnesses(witnesses).build()
    }
    fn commit(&mut self, tx: &TransactionView, label: &str) -> u64 {
        let cycles = self
            .ctx
            .verify_tx(tx, MAX_CYCLES)
            .unwrap_or_else(|e| panic!("{label} rejected: {e:?}"));
        let hash = tx.hash();
        println!(
            "{label} tx=0x{} bytes={} cycles={cycles}",
            hex::encode(hash.as_slice()),
            tx.data().as_slice().len()
        );
        for point in tx.input_pts_iter() {
            assert!(
                self.ctx.cells.remove(&point).is_some(),
                "missing committed input {point:?}"
            );
        }
        for (index, (cell, data)) in tx
            .outputs()
            .into_iter()
            .zip(tx.outputs_data().into_iter())
            .enumerate()
        {
            let out_point = OutPoint::new_builder()
                .tx_hash(hash.clone())
                .index(index as u32)
                .build();
            self.ctx
                .create_cell_with_out_point(out_point, cell, data.raw_data());
        }
        cycles
    }
    fn reject(&mut self, tx: &TransactionView, label: &str) -> String {
        match self.ctx.verify_tx(tx, MAX_CYCLES) {
            Ok(cycles) => panic!("{label} unexpectedly accepted at {cycles} cycles"),
            Err(error) => {
                let reason = format!("{error:?}");
                println!("{label} rejected={reason}");
                reason
            }
        }
    }
    fn activation_tx(&mut self) -> TransactionView {
        let old_point = self.state_point.as_ref().unwrap().clone();
        let vault_point = self.vault_point.as_ref().unwrap().clone();
        let fee_point = self.fees[0].clone();
        let mut data = self.state_data.clone();
        let offset = vault_point_offset(&data);
        data[offset..offset + 36].copy_from_slice(vault_point.as_slice());
        let state_lock = self.state_lock();
        let state_type = self.state_type.as_ref().unwrap().clone();
        let cell_dep = CellDep::new_builder()
            .out_point(vault_point)
            .dep_type(DepType::Code)
            .build();
        let fee_capacity: u64 = self.ctx.get_cell(&fee_point).unwrap().0.capacity().unpack();
        let witnesses = vec![default_witness().pack(), default_witness().pack()];
        let tx = TransactionBuilder::default()
            .cell_dep(cell_dep)
            .input(CellInput::new_builder().previous_output(old_point).build())
            .input(CellInput::new_builder().previous_output(fee_point.clone()).build())
            .output(output(state_lock, STATE_CAPACITY, Some(state_type)))
            .output(ckb_output(self.fee_lock.clone(), fee_capacity - CKB))
            .set_outputs_data(vec![to_packed_data(&data), empty_data()])
            .set_witnesses(witnesses.clone())
            .build();
        let tx = self.ctx.complete_tx(tx);
        let tx = self.with_fee_signature(tx, 1, &fee_point, witnesses);
        self.state_data = data;
        tx
    }
    fn update_tx(
        &mut self,
        data: Vec<u8>,
        fee_index: usize,
        legacy: bool,
        include_vault: bool,
    ) -> TransactionView {
        let state_point = self.state_point.as_ref().unwrap().clone();
        let fee_point = self.fees[fee_index].clone();
        let mut inputs = vec![
            CellInput::new_builder()
                .previous_output(state_point)
                .build(),
            CellInput::new_builder()
                .previous_output(fee_point.clone())
                .build(),
        ];
        let fee_input_index = 1;
        if include_vault {
            inputs.push(
                CellInput::new_builder()
                    .previous_output(self.vault_point.as_ref().unwrap().clone())
                    .build(),
            );
        }
        let state_lock = self.state_lock();
        let state_type = self.state_type.as_ref().unwrap().clone();
        let fee_cap: u64 = self.ctx.get_cell(&fee_point).unwrap().0.capacity().unpack();
        let change = fee_cap - CKB;
        let builder = TransactionBuilder::default()
            .set_inputs(inputs)
            .set_outputs(vec![
                output(state_lock, STATE_CAPACITY, Some(state_type)),
                ckb_output(self.fee_lock.clone(), change),
            ])
            .set_outputs_data(vec![to_packed_data(&data), empty_data()]);
        let mut witnesses = vec![default_witness().pack(); if include_vault { 3 } else { 2 }];
        if legacy {
            witnesses[0] = WitnessArgs::new_builder()
                .output_type(Some(Bytes::from_static(b"MORPHFR!")).pack())
                .build()
                .as_bytes()
                .pack();
        }
        let tx = self
            .ctx
            .complete_tx(builder.set_witnesses(witnesses.clone()).build());
        self.with_fee_signature(tx, fee_input_index, &fee_point, witnesses)
    }
    fn publish_candidate(
        &mut self,
        number: u64,
        allocations: [u64; 2],
        fee_index: usize,
    ) -> (TransactionView, Vec<u8>) {
        let point = self.vault_point.as_ref().unwrap().as_slice().to_vec();
        let data = self.signed_state(PHASE_PUBLISHED, number, allocations, &point);
        let tx = self.update_tx(data.clone(), fee_index, false, false);
        (tx, data)
    }
    fn settle_tx(
        &mut self,
        since: u64,
        allocations: [u64; 2],
        wrong_identity: bool,
        fee_index: usize,
        vault_mode: u8,
    ) -> TransactionView {
        let state_point = self.state_point.as_ref().unwrap().clone();
        let vault_point = self.vault_point.as_ref().unwrap().clone();
        let fee_point = self.fees[fee_index].clone();
        let inputs = match vault_mode {
            1 => vec![
                CellInput::new_builder()
                    .previous_output(state_point)
                    .since(since)
                    .build(),
                CellInput::new_builder()
                    .previous_output(fee_point.clone())
                    .build(),
            ],
            2 => vec![
                CellInput::new_builder()
                    .previous_output(state_point)
                    .since(since)
                    .build(),
                CellInput::new_builder()
                    .previous_output(vault_point.clone())
                    .build(),
                CellInput::new_builder()
                    .previous_output(vault_point.clone())
                    .build(),
                CellInput::new_builder()
                    .previous_output(fee_point.clone())
                    .build(),
            ],
            3 => vec![
                CellInput::new_builder()
                    .previous_output(state_point)
                    .since(since)
                    .build(),
                CellInput::new_builder()
                    .previous_output(self.decoy.clone())
                    .build(),
                CellInput::new_builder()
                    .previous_output(fee_point.clone())
                    .build(),
            ],
            _ => vec![
                CellInput::new_builder()
                    .previous_output(state_point)
                    .since(since)
                    .build(),
                CellInput::new_builder()
                    .previous_output(vault_point)
                    .build(),
                CellInput::new_builder()
                    .previous_output(fee_point.clone())
                    .build(),
            ],
        };
        let mut outputs = Vec::new();
        let mut data = Vec::new();
        if vault_mode != 1 {
            for i in 0..2 {
                if allocations[i] > 0 {
                    let lock = if wrong_identity && i == 0 {
                        self.carrier.clone()
                    } else {
                        self.members[i].payout.clone()
                    };
                    outputs.push(ckb_output(lock, allocations[i]));
                    data.push(empty_data());
                }
            }
        }
        outputs.push(ckb_output(self.state_lock(), STATE_CAPACITY));
        data.push(empty_data());
        let fee_cap: u64 = self.ctx.get_cell(&fee_point).unwrap().0.capacity().unpack();
        outputs.push(ckb_output(self.fee_lock.clone(), fee_cap - CKB));
        data.push(empty_data());
        let witnesses = vec![default_witness().pack(); inputs.len()];
        let tx = self.ctx.complete_tx(
            TransactionBuilder::default()
                .set_inputs(inputs)
                .set_outputs(outputs)
                .set_outputs_data(data)
                .set_witnesses(witnesses.clone())
                .build(),
        );
        self.with_fee_signature(tx, inputs_fee_index(vault_mode), &fee_point, witnesses)
    }
}

fn inputs_fee_index(vault_mode: u8) -> usize {
    match vault_mode {
        1 => 1,
        2 => 3,
        _ => 2,
    }
}
fn vault_point_offset(raw: &[u8]) -> usize {
    assert_eq!(raw.len(), 628);
    304
}
fn mutate_state_output(
    f: &mut Fixture,
    tx: &TransactionView,
    state_data: &[u8],
    state_capacity: u64,
    fee_index: usize,
) -> TransactionView {
    let mut outputs = tx.outputs().into_iter().collect::<Vec<_>>();
    outputs[0] = output(
        f.state_lock(),
        state_capacity,
        Some(f.state_type.as_ref().unwrap().clone()),
    );
    let mut output_data = tx.outputs_data().into_iter().collect::<Vec<_>>();
    output_data[0] = to_packed_data(state_data);
    let witnesses = vec![default_witness().pack(); 2];
    let changed = f.ctx.complete_tx(
        tx.as_advanced_builder()
            .set_outputs(outputs)
            .set_outputs_data(output_data)
            .set_witnesses(witnesses.clone())
            .build(),
    );
    f.with_fee_signature(changed, 1, &f.fees[fee_index].clone(), witnesses)
}
fn assert_rejected(f: &mut Fixture, tx: &TransactionView, label: &str) {
    f.reject(tx, label);
}

#[test]
fn authenticated_two_party_lifecycle_and_measurements() {
    let mut f = Fixture::new();
    let root = f.build_root(RootTamper::None);
    let root_cycles = f.commit(&root, "root_funding");
    let root_hash = root.hash();
    f.state_point = Some(
        OutPoint::new_builder()
            .tx_hash(root_hash.clone())
            .index(0u32)
            .build(),
    );
    f.vault_point = Some(
        OutPoint::new_builder()
            .tx_hash(root_hash)
            .index(1u32)
            .build(),
    );
    let state_lock = f.state_lock();
    let state_bytes = f.state_data.len() as u64;
    let state_occupied = multi_asset_occupied_capacity(
        state_lock.as_slice(),
        Some(f.state_type.as_ref().unwrap().as_slice()),
        state_bytes,
    )
    .unwrap();
    assert_eq!(state_bytes, 628);
    assert_eq!(state_occupied, STATE_CAPACITY);
    let vault_occupied =
        multi_asset_occupied_capacity(f.vault_lock.as_ref().unwrap().as_slice(), None, 0).unwrap();
    println!(
        "funding_measurement state_data_bytes={state_bytes} state_occupied_ckb={} vault_occupied_ckb={} funding_state_carrier_ckb={} vault_ckb=400",
        state_occupied / CKB,
        vault_occupied / CKB,
        STATE_CAPACITY / CKB
    );

    let activation = f.activation_tx();
    let activation_cycles = f.commit(&activation, "activation");
    f.state_point = Some(
        OutPoint::new_builder()
            .tx_hash(activation.hash())
            .index(0u32)
            .build(),
    );

    for (number, allocations, fee_index) in [
        (1, [220 * CKB, 180 * CKB], 1),
        (2, [240 * CKB, 160 * CKB], 2),
        (3, [250 * CKB, 150 * CKB], 3),
    ] {
        let (tx, data) = f.publish_candidate(number, allocations, fee_index);
        let cycles = f.commit(&tx, &format!("publication_{number}"));
        f.state_point = Some(
            OutPoint::new_builder()
                .tx_hash(tx.hash())
                .index(0u32)
                .build(),
        );
        f.state_data = data;
        println!("profile=two_party state_number={number} accepted=true cycles={cycles}");
    }

    let required_since = morph_script_common::relative_block_since(CHALLENGE_BLOCKS).unwrap();
    let premature = f.settle_tx(required_since - 1, [250 * CKB, 150 * CKB], false, 4, 0);
    assert_rejected(&mut f, &premature, "premature_settlement_delay_minus_one");
    let wrong_amount = f.settle_tx(required_since, [249 * CKB, 151 * CKB], false, 4, 0);
    assert_rejected(&mut f, &wrong_amount, "wrong_terminal_amount");
    let wrong_identity = f.settle_tx(required_since, [250 * CKB, 150 * CKB], true, 4, 0);
    assert_rejected(&mut f, &wrong_identity, "wrong_terminal_identity");
    let valid_for_carrier_mutation =
        f.settle_tx(required_since, [250 * CKB, 150 * CKB], false, 4, 0);
    let mut outputs = valid_for_carrier_mutation
        .outputs()
        .into_iter()
        .collect::<Vec<_>>();
    outputs[2] = ckb_output(f.carrier.clone(), STATE_CAPACITY);
    let witnesses = vec![default_witness().pack(); 3];
    let wrong_carrier = f.ctx.complete_tx(
        valid_for_carrier_mutation
            .as_advanced_builder()
            .set_outputs(outputs)
            .set_witnesses(witnesses.clone())
            .build(),
    );
    let wrong_carrier = f.with_fee_signature(
        wrong_carrier,
        2,
        &f.fees[4].clone(),
        witnesses,
    );
    assert_rejected(&mut f, &wrong_carrier, "substituted_carrier_refund_identity");
    let missing_vault = f.settle_tx(required_since, [250 * CKB, 150 * CKB], false, 4, 1);
    assert_rejected(&mut f, &missing_vault, "missing_vault_input");
    let duplicate_vault = f.settle_tx(required_since, [250 * CKB, 150 * CKB], false, 4, 2);
    assert_rejected(&mut f, &duplicate_vault, "duplicated_vault_input");
    let substituted_vault = f.settle_tx(required_since, [250 * CKB, 150 * CKB], false, 4, 3);
    assert_rejected(&mut f, &substituted_vault, "substituted_vault_input");

    let settled = f.settle_tx(required_since, [250 * CKB, 150 * CKB], false, 4, 0);
    let settlement_cycles = f.commit(&settled, "atomic_settlement_state_3");
    // Testtool cannot model canonical duplicate submission after consumed inputs are removed.
    assert!(f.ctx.get_cell(f.state_point.as_ref().unwrap()).is_none());
    assert!(f.ctx.get_cell(f.vault_point.as_ref().unwrap()).is_none());
    println!("duplicate_settlement_inputs_consumed=true node_spent_input_rejection=real-node qualification required");
    assert!(f.ctx.get_cell(f.state_point.as_ref().unwrap()).is_none());
    assert!(f.ctx.get_cell(f.vault_point.as_ref().unwrap()).is_none());
    let outputs = settled.outputs();
    let cap0: u64 = outputs.get(0).unwrap().capacity().unpack();
    let cap1: u64 = outputs.get(1).unwrap().capacity().unpack();
    let cap2: u64 = outputs.get(2).unwrap().capacity().unpack();
    assert_eq!(cap0, 250 * CKB);
    assert_eq!(cap1, 150 * CKB);
    assert_eq!(cap2, STATE_CAPACITY);
    println!(
        "retirement state_removed=true vault_removed=true carrier_refund_ckb={} payout_ckb=[250,150] settlement_cycles={settlement_cycles}",
        STATE_CAPACITY / CKB
    );
    println!(
        "profile_totals root_cycles={root_cycles} activation_cycles={activation_cycles} settlement_cycles={settlement_cycles} baseline_state_bytes=911 candidate_state_bytes={} baseline_min_capacity_ckb=1049 candidate_min_capacity_ckb={} capacity_saved_ckb=283",
        f.state_data.len(),
        state_occupied / CKB
    );
}

#[test]
fn initial_allocation_recovers_without_new_participant_signatures() {
    let mut f = Fixture::new();
    let root = f.build_root(RootTamper::None);
    f.commit(&root, "initial_recovery_root");
    let hash = root.hash();
    f.state_point = Some(
        OutPoint::new_builder()
            .tx_hash(hash.clone())
            .index(0u32)
            .build(),
    );
    f.vault_point = Some(OutPoint::new_builder().tx_hash(hash).index(1u32).build());
    let required_since = morph_script_common::relative_block_since(CHALLENGE_BLOCKS).unwrap();
    let premature = f.settle_tx(required_since - 1, [200 * CKB, 200 * CKB], false, 0, 0);
    assert_rejected(&mut f, &premature, "initial_recovery_before_challenge_delay");
    let tx = f.settle_tx(required_since, [200 * CKB, 200 * CKB], false, 0, 0);
    let parsed = AtomicFactoryState::parse(&f.state_data).unwrap();
    assert_eq!(f.state_data.len(), 628);
    for i in 0..2 {
        assert_eq!(parsed.member_script(i), f.members[i].payout.as_slice());
    }
    let state_witness =
        WitnessArgs::from_slice(&tx.witnesses().get(0).unwrap().raw_data()).unwrap();
    assert!(state_witness.input_type().to_opt().is_none());
    assert!(state_witness.output_type().to_opt().is_none());
    f.commit(&tx, "initial_allocation_recovery");
    assert!(f.ctx.get_cell(f.state_point.as_ref().unwrap()).is_none());
    assert!(f.ctx.get_cell(f.vault_point.as_ref().unwrap()).is_none());
}

#[test]
fn authenticated_creation_and_certificate_adversaries() {
    for (label, tamper) in [
        ("unauthorized_type_id_anchor", RootTamper::BadAnchor),
        ("counterfeit_vault_lock", RootTamper::CounterfeitVault),
        ("root_context_substitution", RootTamper::ChangedContext),
        ("missing_initial_signatures", RootTamper::MissingSignature),
        ("invalid_initial_signature", RootTamper::InvalidSignature),
        (
            "substituted_payout_script_without_certificate",
            RootTamper::SubstitutedPayoutScript,
        ),
        (
            "state_output_one_shannon_below_occupied_capacity",
            RootTamper::UnderfundedState,
        ),
        ("unsupported_active_phase", RootTamper::ActivePhase),
        (
            "unpayable_initial_allocation",
            RootTamper::UnderfundedPayout,
        ),
    ] {
        let mut f = Fixture::new();
        let tx = f.build_root(tamper);
        assert_rejected(&mut f, &tx, label);
    }
}

#[test]
fn certificate_context_is_bound_to_deployment_and_factory_identity() {
    let mut f = Fixture::new();
    let root = f.build_root(RootTamper::None);
    let parsed = AtomicFactoryState::parse(&f.state_data).unwrap();
    let state_type = f.state_type.as_ref().unwrap();
    let anchor = hash32(state_type.args().raw_data().as_ref());
    let deployment_hash = hash32(state_type.code_hash().as_slice());
    let vault_lock_hash = hash32(f.vault_lock.as_ref().unwrap().calc_script_hash().as_slice());
    assert!(parsed
        .verify_certificate(
            &anchor,
            &deployment_hash,
            &f.type_hash,
            &f.vault_code_hash,
            &vault_lock_hash,
        )
        .is_ok());
    let mut wrong_deployment = deployment_hash;
    wrong_deployment[0] ^= 1;
    assert!(parsed
        .verify_certificate(
            &anchor,
            &wrong_deployment,
            &f.type_hash,
            &f.vault_code_hash,
            &vault_lock_hash,
        )
        .is_err());
    let mut wrong_anchor = anchor;
    wrong_anchor[0] ^= 1;
    assert!(parsed
        .verify_certificate(
            &wrong_anchor,
            &deployment_hash,
            &f.type_hash,
            &f.vault_code_hash,
            &vault_lock_hash,
        )
        .is_err());

    let changed_type = f
        .ctx
        .build_script_with_hash_type(
            &f.state_dep,
            ScriptHashType::Data1,
            Bytes::copy_from_slice(&wrong_anchor),
        )
        .unwrap();
    let changed_type_hash = hash32(changed_type.calc_script_hash().as_slice());
    let changed_state_lock = always_lock(&mut f.ctx, &f.always_dep.clone(), changed_type_hash.to_vec());
    let mut outputs = root.outputs().into_iter().collect::<Vec<_>>();
    outputs[0] = output(changed_state_lock, STATE_CAPACITY, Some(changed_type));
    let witnesses = vec![default_witness().pack()];
    let changed = f.ctx.complete_tx(
        root.as_advanced_builder()
            .set_outputs(outputs)
            .set_witnesses(witnesses.clone())
            .build(),
    );
    let changed = f.with_fee_signature(changed, 0, &f.funding.clone(), witnesses);
    assert_rejected(&mut f, &changed, "certificate_replayed_under_other_factory_args");
}

#[test]
fn publication_correction_and_legacy_adversaries() {
    let mut f = Fixture::new();
    let root = f.build_root(RootTamper::None);
    f.commit(&root, "adv_root");
    let root_hash = root.hash();
    f.state_point = Some(
        OutPoint::new_builder()
            .tx_hash(root_hash.clone())
            .index(0u32)
            .build(),
    );
    f.vault_point = Some(
        OutPoint::new_builder()
            .tx_hash(root_hash)
            .index(1u32)
            .build(),
    );
    let activation = f.activation_tx();
    f.commit(&activation, "adv_activation");
    f.state_point = Some(
        OutPoint::new_builder()
            .tx_hash(activation.hash())
            .index(0u32)
            .build(),
    );
    let (first, data1) = f.publish_candidate(1, [220 * CKB, 180 * CKB], 1);
    f.commit(&first, "adv_publish_1");
    f.state_point = Some(
        OutPoint::new_builder()
            .tx_hash(first.hash())
            .index(0u32)
            .build(),
    );
    f.state_data = data1;

    let (encoding_base, encoding_data) = f.publish_candidate(2, [230 * CKB, 170 * CKB], 2);
    let mut appended = encoding_data.clone();
    appended.push(0);
    let appended_tx = mutate_state_output(
        &mut f,
        &encoding_base,
        &appended,
        STATE_CAPACITY + CKB,
        2,
    );
    assert_rejected(&mut f, &appended_tx, "trailing_byte_in_state_encoding");
    let mut missing_certificate = encoding_data.clone();
    missing_certificate.pop();
    let missing_certificate_tx = mutate_state_output(
        &mut f,
        &encoding_base,
        &missing_certificate,
        STATE_CAPACITY,
        2,
    );
    assert_rejected(&mut f, &missing_certificate_tx, "missing_recovery_certificate_byte");
    let mut participant_mismatch = encoding_data.clone();
    participant_mismatch[370] ^= 1;
    let participant_mismatch_tx = f.update_tx(participant_mismatch, 2, false, false);
    assert_rejected(&mut f, &participant_mismatch_tx, "certificate_member_id_mismatch");
    let mut changed_number = encoding_data.clone();
    changed_number[340] ^= 1;
    let changed_number_tx = f.update_tx(changed_number, 2, false, false);
    assert_rejected(&mut f, &changed_number_tx, "certificate_state_number_mismatch");

    let (equal, _) = f.publish_candidate(1, [210 * CKB, 190 * CKB], 2);
    assert_rejected(&mut f, &equal, "equal_number_conflicting_certificate");
    let bound_vault_bytes = f.vault_point.as_ref().unwrap().as_slice().to_vec();
    let lower_data = f.signed_state(
        PHASE_INITIAL_RECOVERY,
        0,
        [200 * CKB, 200 * CKB],
        &bound_vault_bytes,
    );
    let lower = f.update_tx(lower_data, 2, false, false);
    assert_rejected(&mut f, &lower, "lower_number_certificate");
    let vault_bytes = f.vault_point.as_ref().unwrap().as_slice().to_vec();
    let legacy_data = f.signed_state(PHASE_PUBLISHED, 2, [230 * CKB, 170 * CKB], &vault_bytes);
    let legacy = f.update_tx(legacy_data, 2, true, false);
    assert_rejected(&mut f, &legacy, "legacy_witness_rejected");

    let (overfunded, _) = f.publish_candidate(2, [230 * CKB, 171 * CKB], 2);
    assert_rejected(&mut f, &overfunded, "signed_allocation_exceeds_fixed_vault");
    let (underfunded, _) = f.publish_candidate(2, [230 * CKB, 169 * CKB], 2);
    assert_rejected(&mut f, &underfunded, "signed_allocation_below_fixed_vault");

    let (custody, data2) = f.publish_candidate(2, [230 * CKB, 170 * CKB], 2);
    let mut altered_custody = data2.clone();
    let point_at = vault_point_offset(&altered_custody);
    altered_custody[point_at] ^= 1;
    let altered_custody_tx = f.update_tx(altered_custody, 2, false, false);
    assert_rejected(
        &mut f,
        &altered_custody_tx,
        "unauthorized_custody_rebinding",
    );

    let (changed, mut altered) = f.publish_candidate(2, [230 * CKB, 170 * CKB], 2);
    let allocation_at = vault_point_offset(&altered) + 36 + 8;
    altered[allocation_at..allocation_at + 8].copy_from_slice(&(229 * CKB).to_le_bytes());
    let changed_terms = f.update_tx(altered, 2, false, false);
    assert_rejected(&mut f, &changed_terms, "altered_certificate_allocation");

    let (valid, _) = f.publish_candidate(2, [230 * CKB, 170 * CKB], 2);
    let no_fee_signature = valid
        .clone()
        .as_advanced_builder()
        .set_witnesses(vec![default_witness().pack(), default_witness().pack()])
        .build();
    assert_rejected(
        &mut f,
        &no_fee_signature,
        "unauthenticated_external_fee_input",
    );
    let state_point = f.state_point.as_ref().unwrap().clone();
    let state_lock = f.state_lock();
    let state_type = f.state_type.as_ref().unwrap().clone();
    let vault_bytes = f.vault_point.as_ref().unwrap().as_slice().to_vec();
    let unsigned_no_fee_data =
        f.signed_state(PHASE_PUBLISHED, 2, [230 * CKB, 170 * CKB], &vault_bytes);
    let no_external_fee = f.ctx.complete_tx(
        TransactionBuilder::default()
            .input(
                CellInput::new_builder()
                    .previous_output(state_point)
                    .build(),
            )
            .output(output(state_lock, STATE_CAPACITY, Some(state_type)))
            .output_data(to_packed_data(&unsigned_no_fee_data))
            .set_witnesses(vec![default_witness().pack()])
            .build(),
    );
    assert_rejected(
        &mut f,
        &no_external_fee,
        "publication_without_external_fee_input",
    );
    let _ = (legacy, custody, changed, valid);
}

#[test]
fn zero_entitlement_and_exact_payout_capacity_boundary() {
    let mut zero = Fixture::new();
    zero.root_allocations = [0, VAULT_CAPACITY];
    let root = zero.build_root(RootTamper::None);
    zero.commit(&root, "zero_entitlement_root");
    let hash = root.hash();
    zero.state_point = Some(
        OutPoint::new_builder()
            .tx_hash(hash.clone())
            .index(0u32)
            .build(),
    );
    zero.vault_point = Some(OutPoint::new_builder().tx_hash(hash).index(1u32).build());
    let required_since = morph_script_common::relative_block_since(CHALLENGE_BLOCKS).unwrap();
    let settle = zero.settle_tx(required_since, [0, VAULT_CAPACITY], false, 0, 0);
    zero.commit(&settle, "zero_entitlement_atomic_recovery");
    let zouts = settle.outputs();
    assert_eq!(zouts.len(), 3); // nonzero payout, carrier, fee change
    let z0: u64 = zouts.get(0).unwrap().capacity().unpack();
    let z1: u64 = zouts.get(1).unwrap().capacity().unpack();
    assert_eq!(z0, VAULT_CAPACITY);
    assert_eq!(z1, STATE_CAPACITY);

    let mut boundary = Fixture::new();
    let minimum =
        multi_asset_occupied_capacity(boundary.members[0].payout.as_slice(), None, 0).unwrap();
    boundary.root_allocations = [minimum, VAULT_CAPACITY - minimum];
    let root = boundary.build_root(RootTamper::None);
    boundary.commit(&root, "exact_minimum_payout_root");
    let hash = root.hash();
    boundary.state_point = Some(
        OutPoint::new_builder()
            .tx_hash(hash.clone())
            .index(0u32)
            .build(),
    );
    boundary.vault_point = Some(OutPoint::new_builder().tx_hash(hash).index(1u32).build());
    let settle = boundary.settle_tx(required_since, boundary.root_allocations, false, 0, 0);
    boundary.commit(&settle, "exact_minimum_payout_recovery");
    println!(
        "payout_capacity_boundary minimum_shannons={minimum} minimum_ckb={} accepted=true zero_entitlement_accepted=true",
        minimum / CKB
    );

    let mut below = Fixture::new();
    let minimum =
        multi_asset_occupied_capacity(below.members[0].payout.as_slice(), None, 0).unwrap();
    below.root_allocations = [minimum - 1, VAULT_CAPACITY - minimum + 1];
    let tx = below.build_root(RootTamper::None);
    assert_rejected(&mut below, &tx, "payout_capacity_one_shannon_below_minimum");
}

#[test]
fn standalone_vault_cannot_be_spent_without_experimental_state() {
    let mut f = Fixture::new();
    let root = f.build_root(RootTamper::None);
    f.commit(&root, "vault_auth_root");
    let point = OutPoint::new_builder()
        .tx_hash(root.hash())
        .index(1u32)
        .build();
    let tx = f.ctx.complete_tx(
        TransactionBuilder::default()
            .input(CellInput::new_builder().previous_output(point).build())
            .output(ckb_output(f.fee_lock.clone(), VAULT_CAPACITY - CKB))
            .output_data(empty_data())
            .build(),
    );
    assert_rejected(&mut f, &tx, "vault_without_state_authority");
}
