//! Native Spore, mutant, RNA Type and policy all execute in CKB-VM.
//! Only the wallet locks are stubs. No devnet or wallet is required.
use ckb_testtool::{
    builtin::ALWAYS_SUCCESS,
    ckb_types::{
        bytes::Bytes,
        core::{ScriptHashType, TransactionBuilder, TransactionView},
        packed::{CellDep, CellInput, CellOutput, OutPoint, Script, WitnessArgs},
        prelude::*,
    },
    context::Context,
};
use k256::ecdsa::{Signature, SigningKey, signature::hazmat::PrehashSigner};
use morph_rna_policies::{Meter, MeterPolicy, WearPolicy};
use morph_script_common::{
    blake2b256 as hash,
    rna::*,
    spore_channel::TYPE_ID,
    spore_custody::IMMUTABLE_DEP_LOCK_PREIMAGE,
    spore_rna::{RnaPolicy, SporePairTag},
};
use std::{fs, path::Path};

const LIMIT: u64 = 120_000_000;
const WEAR: &str = "morph-rna-wear-policy";
const METER: &str = "morph-rna-meter-policy";
const CORE: &str = "morph-rna-core-type";
const RULE: &str = "morph-rna-core-mutant";

fn binary(name: &str) -> Bytes {
    artifact(name, false)
}
fn artifact(name: &str, growth: bool) -> Bytes {
    let dir = if name.starts_with("morph-") {
        if growth { "rna-growth" } else { "rna-v2" }
    } else {
        "rna-native"
    };
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target")
        .join(dir)
        .join("riscv64imac-unknown-none-elf/release")
        .join(name);
    fs::read(path).expect("run scripts/test-rna.sh").into()
}

fn script(code: Hash, kind: ScriptHashType, args: &[u8]) -> Script {
    Script::new_builder()
        .code_hash(code.pack())
        .hash_type(kind)
        .args(args.pack())
        .build()
}

fn cell(lock: &Script, ty: Option<Script>, ckb: u64) -> CellOutput {
    CellOutput::new_builder()
        .lock(lock.clone())
        .type_(ty.pack())
        .capacity(ckb * 100_000_000)
        .build()
}

fn deploy(ctx: &mut Context, bytes: Bytes, ty: Option<Script>) -> (CellDep, Hash) {
    let lock = script(
        hash(&[IMMUTABLE_DEP_LOCK_PREIMAGE]),
        ScriptHashType::Data1,
        &[],
    );
    let h = hash(&[&bytes]);
    let p = ctx.create_cell(cell(&lock, ty, bytes.len() as u64 + 256), bytes);
    (CellDep::new_builder().out_point(p).build(), h)
}

fn input(point: &OutPoint) -> CellInput {
    CellInput::new_builder()
        .previous_output(point.clone())
        .build()
}

struct Lab {
    ctx: Context,
    deps: Vec<CellDep>,
    args: RnaArgs,
    spore: OutPoint,
    rna: OutPoint,
    head: Checkpoint,
    bob: Script,
}

impl Lab {
    fn new<P: Policy>(name: &str, verification: Verification) -> Self {
        Self::using::<P>(name, verification, false)
    }

    fn using<P: Policy>(name: &str, verification: Verification, growth: bool) -> Self {
        let binary = |name| artifact(name, growth);
        let mut ctx = Context::default();
        let lock = ctx.deploy_cell(ALWAYS_SUCCESS.clone());
        let alice = ctx
            .build_script_with_hash_type(&lock, ScriptHashType::Data1, Bytes::from_static(b"Alice"))
            .unwrap();
        let bob = ctx
            .build_script_with_hash_type(&lock, ScriptHashType::Data1, Bytes::from_static(b"Bob"))
            .unwrap();
        let spore = script(TYPE_ID, ScriptHashType::Type, &[1; 32]);
        let mutant = script(TYPE_ID, ScriptHashType::Type, &[5; 32]);
        let spore_type = spore.calc_script_hash().unpack();
        let mutant_type = mutant.calc_script_hash().unpack();
        let rule_id = [9; 32];
        let rule = script(mutant_type, ScriptHashType::Type, &rule_id);
        let (a, spore_elf) = deploy(&mut ctx, binary("spore"), Some(spore));
        let (b, mutant_elf) = deploy(&mut ctx, binary("spore_extension_rust"), Some(mutant));
        let (c, rule_elf) = deploy(&mut ctx, binary(RULE), Some(rule));
        let (d, core) = deploy(&mut ctx, binary(CORE), None);
        let (e, program) = deploy(&mut ctx, binary(name), None);
        let manifest = Manifest {
            native: RnaPolicy {
                spore_type,
                spore_elf,
                mutant_type,
                mutant_elf,
                rule_id,
                rule_elf,
            },
            program,
            verification,
        };
        let (f, policy) = deploy(&mut ctx, manifest.encode().unwrap().to_vec().into(), None);
        let deps = vec![a, b, c, d, e, f];
        let coin = ctx.create_cell(cell(&alice, None, 800), Bytes::new());
        let funding = input(&coin);
        let id = hash(&[funding.as_slice(), &0u64.to_le_bytes()]);
        let spore = script(spore_type, ScriptHashType::Type, &id);
        let args = RnaArgs {
            spore_identity: spore.calc_script_hash().unpack(),
            policy,
        };
        let rna = script(core, ScriptHashType::Data1, &args.encode());
        let head = Checkpoint::genesis(&args, P::initial(&args));
        let tag = SporePairTag {
            rule_id,
            policy,
            identity: Some(hash(&[b"fixture/asset", &id])),
        };
        let mint = TransactionBuilder::default()
            .cell_deps(deps.clone())
            .input(funding)
            .output(cell(&alice, Some(spore), 407))
            .output(cell(&alice, Some(rna), 350))
            .output_data(tag.encode().unwrap().pack())
            .output_data(head.encode().as_slice().pack())
            .build();
        let mint = ctx.complete_tx(mint);
        let cycles = ctx.verify_tx(&mint, LIMIT).expect("native mint");
        println!("{name} mint {cycles} cycles");
        let bad = Checkpoint::genesis(&args, state_root(b"wrong initial state"));
        let invalid = mint
            .as_advanced_builder()
            .set_outputs_data(vec![
                mint.outputs_data().get(0).unwrap(),
                bad.encode().as_slice().pack(),
            ])
            .build();
        assert!(ctx.verify_tx(&invalid, LIMIT).is_err());
        let orphan = mint
            .as_advanced_builder()
            .set_outputs(vec![mint.outputs().get(0).unwrap()])
            .set_outputs_data(vec![mint.outputs_data().get(0).unwrap()])
            .build();
        assert!(ctx.verify_tx(&orphan, LIMIT).is_err());
        let [spore, rna] = record(&mut ctx, &mint);
        Self {
            ctx,
            deps,
            args,
            spore,
            rna,
            head,
            bob,
        }
    }

    fn update(&mut self, next: Checkpoint, ev: Event<'_>) -> TransactionView {
        let (output, _) = self.ctx.get_cell(&self.rna).unwrap();
        let witness = WitnessArgs::new_builder()
            .input_type(Some(Bytes::from(ev.encode().unwrap())).pack())
            .build();
        let tx = TransactionBuilder::default()
            .cell_deps(self.deps.clone())
            .cell_dep(CellDep::new_builder().out_point(self.spore.clone()).build())
            .input(input(&self.rna))
            .output(output)
            .output_data(next.encode().as_slice().pack())
            .witness(witness.as_bytes().pack())
            .build();
        self.ctx.complete_tx(tx)
    }

    fn commit(&mut self, tx: &TransactionView, next: Checkpoint) {
        let cycles = self
            .ctx
            .verify_tx(tx, LIMIT)
            .expect("standalone RNA update");
        println!("RNA revision {} used {cycles} cycles", next.revision);
        [self.rna] = record(&mut self.ctx, tx);
        self.head = next;
    }

    fn transfer(&mut self) {
        let (spore, tag) = self.ctx.get_cell(&self.spore).unwrap();
        let (rna, checkpoint) = self.ctx.get_cell(&self.rna).unwrap();
        let moved = spore.as_builder().lock(self.bob.clone()).build();
        let pair = TransactionBuilder::default()
            .cell_deps(self.deps.clone())
            .input(input(&self.spore))
            .input(input(&self.rna))
            .output(moved.clone())
            .output(rna.clone().as_builder().lock(self.bob.clone()).build())
            .output_data(tag.pack())
            .output_data(checkpoint.pack())
            .build();
        let pair = self.ctx.complete_tx(pair);
        let split = pair
            .as_advanced_builder()
            .set_outputs(vec![moved, rna])
            .build();
        assert!(self.ctx.verify_tx(&split, LIMIT).is_err());
        let forged = Checkpoint {
            revision: self.head.revision + 1,
            ..self.head
        };
        let changed = pair
            .as_advanced_builder()
            .set_outputs_data(vec![tag.pack(), forged.encode().as_slice().pack()])
            .build();
        assert!(self.ctx.verify_tx(&changed, LIMIT).is_err());
        let cycles = self.ctx.verify_tx(&pair, LIMIT).expect("paired transfer");
        println!("Paired transfer used {cycles} cycles");
        [self.spore, self.rna] = record(&mut self.ctx, &pair);
    }
}

fn record<const N: usize>(ctx: &mut Context, tx: &TransactionView) -> [OutPoint; N] {
    assert_eq!(tx.outputs().len(), N);
    std::array::from_fn(|i| {
        let point = OutPoint::new_builder()
            .tx_hash(tx.hash())
            .index(i as u32)
            .build();
        ctx.create_cell_with_out_point(
            point.clone(),
            tx.outputs().get(i).unwrap(),
            tx.outputs_data().get(i).unwrap().raw_data(),
        );
        point
    })
}

#[test]
#[ignore = "requires scripts/test-rna.sh"]
fn wear_and_service_book_use_the_same_core_and_rule() {
    let mut lab = Lab::new::<WearPolicy>(WEAR, Verification::Deterministic);
    let step = Event {
        before: &80u16.to_le_bytes(),
        after: &63u16.to_le_bytes(),
        action: &[1, 3, 0, 0, 0, 6, 0, 0, 8, 0, 1, 3, 0],
        evidence: &[],
    };
    let next = lab.head.successor(&lab.args, step).unwrap();
    let tx = lab.update(next, step);
    lab.commit(&tx, next);
    lab.transfer();
    let repair = Event {
        before: step.after,
        after: step.before,
        ..step
    };
    let forged = lab.head.successor(&lab.args, repair).unwrap();
    let tx = lab.update(forged, repair);
    assert!(lab.ctx.verify_tx(&tx, LIMIT).is_err());

    let mut lab = Lab::new::<MeterPolicy>(METER, Verification::Deterministic);
    let mut meter = Meter::NEW;
    for action in [&[1, 120, 0][..], &[2], &[3, 4], &[1, 40, 0]] {
        let after = meter.apply(action).unwrap();
        let step = Event {
            before: &meter.encode(),
            after: &after.encode(),
            action,
            evidence: &[],
        };
        let next = lab.head.successor(&lab.args, step).unwrap();
        let tx = lab.update(next, step);
        lab.commit(&tx, next);
        if next.revision == 2 {
            lab.transfer();
        }
        meter = after;
    }
    assert_eq!(
        meter,
        Meter {
            hours: 160,
            services: 1,
            remaining: 960,
            class: 4
        }
    );
}

#[test]
#[ignore = "requires scripts/test-rna.sh"]
fn standalone_updates_require_the_selected_program_and_exact_lineage() {
    let mut lab = Lab::new::<MeterPolicy>(METER, Verification::Deterministic);
    let step = Event {
        before: &Meter::NEW.encode(),
        after: &Meter::NEW.apply(&[1, 12, 0]).unwrap().encode(),
        action: &[1, 12, 0],
        evidence: &[],
    };
    let next = lab.head.successor(&lab.args, step).unwrap();
    let tx = lab.update(next, step);
    let mut wrong = tx.cell_deps().into_iter().collect::<Vec<_>>();
    let program = wrong.remove(4);
    let missing = tx
        .as_advanced_builder()
        .set_cell_deps(wrong.clone())
        .build();
    assert!(lab.ctx.verify_tx(&missing, LIMIT).is_err());
    wrong.push(deploy(&mut lab.ctx, binary(WEAR), None).0);
    let replaced = tx
        .as_advanced_builder()
        .set_cell_deps(wrong.clone())
        .build();
    assert!(lab.ctx.verify_tx(&replaced, LIMIT).is_err());
    // Another program can coexist. Its position cannot select the policy.
    wrong.push(program);
    let both = tx.as_advanced_builder().set_cell_deps(wrong).build();
    lab.ctx.verify_tx(&both, LIMIT).unwrap();
    let without_nft = tx
        .as_advanced_builder()
        .set_cell_deps(
            tx.cell_deps()
                .into_iter()
                .filter(|d| d.out_point() != lab.spore)
                .collect(),
        )
        .build();
    assert!(lab.ctx.verify_tx(&without_nft, LIMIT).is_err());
    for incorrect in [
        Checkpoint {
            revision: next.revision + 1,
            ..next
        },
        Checkpoint {
            history_root: [7; 32],
            ..next
        },
        Checkpoint {
            state_root: lab.head.state_root,
            ..next
        },
    ] {
        let bad = lab.update(incorrect, step);
        assert!(lab.ctx.verify_tx(&bad, LIMIT).is_err());
    }
    let output = tx.outputs().get(0).unwrap();
    let stolen = output.clone().as_builder().lock(lab.bob.clone()).build();
    let split = tx.as_advanced_builder().set_outputs(vec![stolen]).build();
    assert!(lab.ctx.verify_tx(&split, LIMIT).is_err());
    let duplicate = tx
        .as_advanced_builder()
        .output(output.clone())
        .output_data(next.encode().as_slice().pack())
        .build();
    assert!(lab.ctx.verify_tx(&duplicate, LIMIT).is_err());
    let changed = output.as_builder().capacity(349u64 * 100_000_000).build();
    assert!(
        lab.ctx
            .verify_tx(
                &tx.as_advanced_builder().set_outputs(vec![changed]).build(),
                LIMIT
            )
            .is_err()
    );
    let lied = Event {
        action: &[1, 13, 0],
        ..step
    };
    let body = lab.head.successor(&lab.args, lied).unwrap();
    let invalid = lab.update(body, lied);
    assert!(lab.ctx.verify_tx(&invalid, LIMIT).is_err());
    lab.commit(&tx, next);
    let replay = lab.update(next, step);
    assert!(lab.ctx.verify_tx(&replay, LIMIT).is_err());
}

fn sign(key: &SigningKey, lab: &Lab, head: Checkpoint) -> Vec<u8> {
    let mut data = key.verifying_key().to_sec1_point(true).as_bytes().to_vec();
    let sig: Signature = key
        .sign_prehash(&head.receipt(&lab.args, lab.rna.as_slice().try_into().unwrap()))
        .unwrap();
    data.extend_from_slice(&sig.to_bytes());
    data
}

#[test]
#[ignore = "requires scripts/test-rna.sh"]
fn an_issuer_receipt_and_a_valid_meter_reading_are_both_required() {
    let key = SigningKey::from_slice(&[11; 32]).unwrap();
    let issuer = issuer_id(
        key.verifying_key()
            .to_sec1_point(true)
            .as_bytes()
            .try_into()
            .unwrap(),
    );
    let mut lab = Lab::new::<MeterPolicy>(METER, Verification::Attested(issuer));
    let step = Event {
        before: &Meter::NEW.encode(),
        after: &Meter::NEW.apply(&[1, 20, 0]).unwrap().encode(),
        action: &[1, 20, 0],
        evidence: &[],
    };
    let next = lab.head.successor(&lab.args, step).unwrap();
    let unsigned = lab.update(next, step);
    assert!(lab.ctx.verify_tx(&unsigned, LIMIT).is_err());
    let other = SigningKey::from_slice(&[12; 32]).unwrap();
    let wrong = lab.update(
        next,
        Event {
            evidence: &sign(&other, &lab, next),
            ..step
        },
    );
    assert!(lab.ctx.verify_tx(&wrong, LIMIT).is_err());
    let lie = Event {
        action: &[1, 19, 0],
        ..step
    };
    let forged = lab.head.successor(&lab.args, lie).unwrap();
    let invalid = lab.update(
        forged,
        Event {
            evidence: &sign(&key, &lab, forged),
            ..lie
        },
    );
    assert!(lab.ctx.verify_tx(&invalid, LIMIT).is_err());
    let previous = sign(&key, &lab, next);
    lab.transfer();
    let stale = lab.update(
        next,
        Event {
            evidence: &previous,
            ..step
        },
    );
    assert!(lab.ctx.verify_tx(&stale, LIMIT).is_err());
    let signed = lab.update(
        next,
        Event {
            evidence: &sign(&key, &lab, next),
            ..step
        },
    );
    lab.commit(&signed, next);
}

#[path = "native/layout.rs"]
mod layout;

#[path = "native/market.rs"]
mod market;
