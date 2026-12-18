use super::*;
use morph_rna_market::*;
use morph_script_common::relative_block_since;
const CKB: u64 = 100_000_000;
const DATA: ScriptHashType = ScriptHashType::Data1;

fn describe((output, data): &(CellOutput, Bytes)) -> AssetCell {
    AssetCell {
        ty: output.type_().to_opt().unwrap().calc_script_hash().unpack(),
        capacity: output.capacity().unpack(),
        data: hash(&[data]),
    }
}

fn save(ctx: &mut Context, tx: &TransactionView) -> Vec<OutPoint> {
    tx.outputs_with_data_iter()
        .enumerate()
        .map(|(i, (cell, data))| {
            let point = OutPoint::new_builder()
                .tx_hash(tx.hash())
                .index(i as u32)
                .build();
            ctx.create_cell_with_out_point(point.clone(), cell, data);
            point
        })
        .collect()
}

struct Sale {
    lab: Lab,
    wallets: [Script; 2],
    keys: [SigningKey; 2],
    terms: Terms,
    ty: Hash,
    state: OutPoint,
    assets: Vec<OutPoint>,
}

impl Sale {
    fn open(count: usize) -> Self {
        Self::fund(count, None)
    }

    fn fund(count: usize, release: Option<TransactionView>) -> Self {
        Self::meter(count, release, false)
    }
    fn meter(count: usize, release: Option<TransactionView>, growth: bool) -> Self {
        let mut lab = Lab::using::<MeterPolicy>(METER, Verification::Deterministic, growth);
        // Make the sale carry actual application history through custody.
        let event = Event {
            before: &Meter::NEW.encode(),
            after: &Meter::NEW.apply(&[1, 120, 0]).unwrap().encode(),
            action: &[1, 120, 0],
            evidence: &[],
        };
        let head = lab.head.successor(&lab.args, event).unwrap();
        let tx = lab.update(head, event);
        lab.commit(&tx, head);
        Self::fund_pair(count, release, growth, lab)
    }
    fn fund_pair(
        count: usize,
        release: Option<TransactionView>,
        growth: bool,
        mut lab: Lab,
    ) -> Self {
        let binary = |name| artifact(name, growth);
        let alice = lab.ctx.get_cell(&lab.spore).unwrap().0.lock();
        let mut wallets = [alice, lab.bob.clone()];
        let mut buyer_funds = (600 + 1000 * count as u64) * CKB;
        let mut price = 1000 * CKB;
        let released = release.map(|tx| {
            let out = tx.outputs().get(3).unwrap();
            assert!(out.type_().is_none());
            assert!(tx.outputs_data().get(3).unwrap().raw_data().is_empty());
            wallets[1] = out.lock();
            buyer_funds = out.capacity().unpack();
            assert_eq!(buyer_funds, 500 * CKB);
            price = 100 * CKB;
            let point = save(&mut lab.ctx, &tx)[3].clone();
            assert_eq!(point.tx_hash(), tx.hash());
            point
        });
        let keys = [11u8, 12].map(|n| SigningKey::from_slice(&[n; 32]).unwrap());
        let mut terms = Terms {
            delay: 24,
            keys: keys.each_ref().map(|k| {
                k.verifying_key()
                    .to_sec1_point(true)
                    .as_bytes()
                    .try_into()
                    .unwrap()
            }),
            owners: wallets.each_ref().map(|l| l.calc_script_hash().unpack()),
            funds: [600 * CKB, buyer_funds],
            lots: vec![],
        };
        let (_, program) = deploy(&mut lab.ctx, binary("morph-rna-market"), None);
        let [a, b] = [0, 1].map(|i| {
            if i == 1
                && let Some(point) = &released
            {
                return input(point);
            }
            input(
                &lab.ctx.create_cell(
                    CellOutput::new_builder()
                        .lock(wallets[i].clone())
                        .capacity(terms.funds[i])
                        .build(),
                    Bytes::new(),
                ),
            )
        });
        let anchor = hash(&[a.as_slice(), &0u64.to_le_bytes()]);
        let mode = if growth { ScriptHashType::Data2 } else { DATA };
        let ty_script = script(program, mode, &anchor);
        let ty = ty_script.calc_script_hash().unpack();
        let lock = script(program, mode, &lock_args(STATE, &ty));
        let vault = script(program, mode, &lock_args(VAULT, &ty));
        let mut pairs = vec![[lab.spore.clone(), lab.rna.clone()]];
        for _ in 1..count {
            let mint_input = input(
                &lab.ctx
                    .create_cell(cell(&wallets[0], None, 800), Bytes::new()),
            );
            let id = hash(&[mint_input.as_slice(), &0u64.to_le_bytes()]);
            let (original, tag) = lab.ctx.get_cell(&lab.spore).unwrap();
            let native = original
                .type_()
                .to_opt()
                .unwrap()
                .as_builder()
                .args(id.as_slice().pack())
                .build();
            let args = RnaArgs {
                spore_identity: native.calc_script_hash().unpack(),
                ..lab.args
            };
            let rna = script(hash(&[&binary(CORE)]), DATA, &args.encode());
            let genesis = Checkpoint::genesis(&args, MeterPolicy::initial(&args));
            let tx = TransactionBuilder::default()
                .cell_deps(lab.deps.clone())
                .input(mint_input)
                .output(cell(&wallets[0], Some(native), 407))
                .output(cell(&wallets[0], Some(rna), 350))
                .output_data(tag.pack())
                .output_data(genesis.encode().as_slice().pack())
                .build();
            let mint = lab.ctx.complete_tx(tx);
            lab.ctx.verify_tx(&mint, LIMIT).unwrap();
            pairs.push(record(&mut lab.ctx, &mint));
        }
        let mut tx = TransactionBuilder::default()
            .cell_deps(lab.deps.clone())
            .input(a)
            .input(b)
            .output(
                CellOutput::new_builder()
                    .lock(lock)
                    .type_(Some(ty_script).pack())
                    .capacity(terms.funds.iter().sum::<u64>())
                    .build(),
            );
        let mut frozen = vec![];
        for points in pairs {
            let pair = points.each_ref().map(|p| lab.ctx.get_cell(p).unwrap());
            terms.lots.push(Lot {
                seller: 0,
                price,
                pair: commitment(describe(&pair[0]), describe(&pair[1])),
            });
            for (p, (out, data)) in points.iter().zip(pair) {
                tx = tx
                    .input(input(p))
                    .output(out.as_builder().lock(vault.clone()).build());
                frozen.push(data.pack());
            }
        }
        let initial = terms.initial().unwrap();
        let opening = terms.data(false, initial).unwrap();
        #[cfg(feature = "growth")]
        let opening = if growth {
            live::Head::opening(&terms)
                .unwrap()
                .data(&terms, false)
                .unwrap()
        } else {
            opening
        };
        let tx = tx.output_data(opening.pack()).outputs_data(frozen).build();
        let tx = lab.ctx.complete_tx(tx);
        if let Some(point) = &released {
            assert_eq!(tx.inputs().get(1).unwrap().previous_output(), *point);
        }
        let output = tx.outputs().get(0).unwrap();
        let used = ckb_testtool::ckb_types::core::Capacity::bytes(
            tx.outputs_data().get(0).unwrap().raw_data().len(),
        )
        .unwrap();
        let occupied = output.occupied_capacity(used).unwrap().as_u64() / CKB;
        assert_eq!(
            occupied,
            335 + 41 * count as u64 + if growth { 32 } else { 0 }
        );
        println!("State occupied {occupied} CKB for {count} pair(s)");
        let cycles = lab.ctx.verify_tx(&tx, LIMIT).expect("open market");
        println!("Funded {count} pairs in {cycles} cycles");
        let mut outputs = save(&mut lab.ctx, &tx);
        let state = outputs.remove(0);
        Self {
            lab,
            wallets,
            keys,
            terms,
            ty,
            state,
            assets: outputs,
        }
    }

    fn sign(&self, body: Allocation, close: bool) -> Vec<u8> {
        let point = close.then(|| self.state.as_slice().try_into().unwrap());
        let digest = self.terms.digest(&self.ty, body, point).unwrap();
        let mut sigs = vec![];
        for k in &self.keys {
            let sig: Signature = k.sign_prehash(&digest).unwrap();
            sigs.extend_from_slice(&sig.to_bytes());
        }
        sigs
    }

    fn publish(&mut self, body: Allocation, op: u8) -> TransactionView {
        let mut witness = vec![op];
        if op == PUBLISH {
            witness.extend(self.sign(body, false));
        }
        let (state, _) = self.lab.ctx.get_cell(&self.state).unwrap();
        let tx = TransactionBuilder::default()
            .input(input(&self.state))
            .output(state)
            .output_data(self.terms.data(true, body).unwrap().pack())
            .witness(witness.pack())
            .build();
        self.lab.ctx.complete_tx(tx)
    }

    fn close(&mut self, body: Allocation, op: u8, since: u64) -> TransactionView {
        let mut witness = vec![op];
        if op == CLOSE {
            witness.extend(self.sign(body, true));
            witness.extend(body.encode());
        }
        let mut tx = TransactionBuilder::default()
            .cell_deps(self.lab.deps.clone())
            .input(input(&self.state).as_builder().since(since).build())
            .witness(witness.pack());
        for i in 0..2 {
            tx = tx
                .output(
                    CellOutput::new_builder()
                        .lock(self.wallets[i].clone())
                        .capacity(body.balances[i])
                        .build(),
                )
                .output_data(Bytes::new().pack());
        }
        for (i, p) in self.assets.iter().enumerate() {
            let (out, data) = self.lab.ctx.get_cell(p).unwrap();
            let beneficiary = usize::from((body.beneficiaries >> (i / 2)) & 1);
            tx = tx
                .input(input(p))
                .output(
                    out.as_builder()
                        .lock(self.wallets[beneficiary].clone())
                        .build(),
                )
                .output_data(data.pack());
        }
        self.lab.ctx.complete_tx(tx.build())
    }

    fn accept(&mut self, tx: &TransactionView) {
        let cycles = self.lab.ctx.verify_tx(tx, LIMIT).expect("signed state");
        println!("Publication used {cycles} cycles");
        [self.state] = record(&mut self.lab.ctx, tx);
    }

    fn reject(&self, tx: &TransactionView) {
        assert!(self.lab.ctx.verify_tx(tx, LIMIT).is_err());
    }
}

#[test]
#[ignore = "requires scripts/test-rna.sh"]
fn payment_and_asset_resolve_together_after_a_newer_challenge() {
    let mut s = Sale::open(1);
    let prior = s.terms.allocate(1, 0).unwrap();
    let sold = s.terms.allocate(2, 1).unwrap();
    assert_eq!(sold.balances, [1600 * CKB, 600 * CKB]);
    let early = s.close(sold, FINAL, relative_block_since(24).unwrap());
    s.reject(&early);
    let coop = s.close(sold, CLOSE, 0);
    s.lab.ctx.verify_tx(&coop, LIMIT).expect("cooperative sale");
    let mut no_payment = coop.outputs().into_iter().collect::<Vec<_>>();
    for (i, amount) in s.terms.funds.into_iter().enumerate() {
        no_payment[i] = no_payment[i].clone().as_builder().capacity(amount).build();
    }
    s.reject(&coop.as_advanced_builder().set_outputs(no_payment).build());
    let mut kept = coop.outputs().into_iter().collect::<Vec<_>>();
    for asset in &mut kept[2..] {
        *asset = asset
            .clone()
            .as_builder()
            .lock(s.wallets[0].clone())
            .build();
    }
    s.reject(&coop.as_advanced_builder().set_outputs(kept).build());
    let mut forged = vec![CLOSE];
    forged.extend(s.sign(sold, false));
    forged.extend(sold.encode());
    s.reject(
        &coop
            .as_advanced_builder()
            .set_witnesses(vec![forged.pack()])
            .build(),
    );
    let mut without_state = coop.inputs().into_iter().collect::<Vec<_>>();
    without_state.remove(0);
    s.reject(&coop.as_advanced_builder().set_inputs(without_state).build());
    let old = s.publish(prior, PUBLISH);
    s.accept(&old);
    let closing = s.close(sold, CLOSE, 0);
    s.reject(
        &closing
            .as_advanced_builder()
            .set_witnesses(coop.witnesses().into_iter().collect())
            .build(),
    );
    let newer = s.publish(sold, PUBLISH);
    let mut sigs = newer.witnesses().get(0).unwrap().raw_data().to_vec();
    sigs[100] ^= 1;
    s.reject(
        &newer
            .as_advanced_builder()
            .set_witnesses(vec![sigs.pack()])
            .build(),
    );
    s.accept(&newer);
    let stale = s.publish(prior, PUBLISH);
    s.reject(&stale);
    let short = s.close(sold, FINAL, relative_block_since(23).unwrap());
    s.reject(&short);
    let old_exit = s.close(prior, FINAL, relative_block_since(24).unwrap());
    s.reject(&old_exit);
    let last = s.close(sold, FINAL, relative_block_since(24).unwrap());
    let cycles = s.lab.ctx.verify_tx(&last, LIMIT).expect("timeout sale");
    println!("Timeout used {cycles} cycles");
    assert_eq!(last.outputs().as_slice(), coop.outputs().as_slice());
    assert_eq!(
        last.outputs_data().as_slice(),
        coop.outputs_data().as_slice()
    );
    let points = save(&mut s.lab.ctx, &last);
    s.lab.spore = points[2].clone();
    s.lab.rna = points[3].clone();
    let meter = Meter::NEW.apply(&[1, 120, 0]).unwrap();
    let e = Event {
        before: &meter.encode(),
        after: &meter.apply(&[2]).unwrap().encode(),
        action: &[2],
        evidence: &[],
    };
    let head = s.lab.head.successor(&s.lab.args, e).unwrap();
    let tx = s.lab.update(head, e);
    s.lab.commit(&tx, head);
}

#[test]
#[ignore = "requires scripts/test-rna.sh"]
fn four_assets_share_a_state_and_the_unsold_pairs_go_home() {
    let mut s = Sale::open(4);
    let sold = s.terms.allocate(1, 0b0101).unwrap();
    assert_eq!(sold.balances, [2600 * CKB, 2600 * CKB]);
    let coop = s.close(sold, CLOSE, 0);
    let cycles = s.lab.ctx.verify_tx(&coop, LIMIT).expect("batch sale");
    println!("Four-pair cooperative exit used {cycles} cycles");
    for (i, party) in [1, 0, 1, 0].into_iter().enumerate() {
        for j in 2..4 {
            assert_eq!(
                coop.outputs().get(i * 2 + j).unwrap().lock(),
                s.wallets[party]
            );
        }
    }
    let mut swapped = coop.outputs().into_iter().collect::<Vec<_>>();
    swapped.swap(2, 6);
    swapped.swap(3, 7);
    let mut contents = coop.outputs_data().into_iter().collect::<Vec<_>>();
    contents.swap(2, 6);
    contents.swap(3, 7);
    s.reject(
        &coop
            .as_advanced_builder()
            .set_outputs(swapped)
            .set_outputs_data(contents)
            .build(),
    );
    let publish = s.publish(sold, PUBLISH);
    s.accept(&publish);
    let last = s.close(sold, FINAL, relative_block_since(24).unwrap());
    s.lab.ctx.verify_tx(&last, LIMIT).expect("batch finalise");
    assert_eq!(last.outputs().as_slice(), coop.outputs().as_slice());
    assert_eq!(
        last.outputs_data().as_slice(),
        coop.outputs_data().as_slice()
    );
}

#[test]
#[ignore = "requires scripts/test-rna.sh"]
fn either_side_can_start_a_refund_but_cannot_reset_the_clock() {
    let mut s = Sale::open(1);
    let initial = s.terms.initial().unwrap();
    let start = s.publish(initial, START);
    s.accept(&start);
    let reset = s.publish(initial, START);
    s.reject(&reset);
    let mut sale = s.terms.allocate(1, 1).unwrap();
    let paid = s.publish(sale, PUBLISH);
    sale.balances[0] -= 1;
    sale.balances[1] += 1;
    assert!(s.terms.check(sale).is_err());
    let mut data = paid.outputs_data().get(0).unwrap().raw_data().to_vec();
    let offset = data.len() - BODY;
    data[offset..].copy_from_slice(&sale.encode());
    s.reject(
        &paid
            .as_advanced_builder()
            .set_outputs_data(vec![data.pack()])
            .build(),
    );
    let direct = s.close(initial, FINAL, 24);
    s.reject(&direct);
    let refund = s.close(initial, FINAL, relative_block_since(24).unwrap());
    s.lab.ctx.verify_tx(&refund, LIMIT).unwrap();
    assert_eq!(refund.outputs().get(2).unwrap().lock(), s.wallets[0]);
    assert_eq!(refund.outputs().get(3).unwrap().lock(), s.wallets[0]);
}

#[test]
#[ignore = "requires scripts/test-rna.sh --factory"]
fn from_factory_release_to_shared_custody() {
    let raw = fs::read(std::env::var_os("MORPH_TEST_RNA_RELEASE").unwrap()).unwrap();
    let release = ckb_testtool::ckb_types::packed::Transaction::from_slice(&raw)
        .unwrap()
        .into_view();
    let mut s = Sale::fund(2, Some(release));
    let sold = s.terms.allocate(1, 3).unwrap();
    assert_eq!(sold.balances, [800 * CKB, 300 * CKB]);
    let signed = s.publish(sold, PUBLISH);
    s.accept(&signed);
    let tx = s.close(sold, FINAL, relative_block_since(24).unwrap());
    s.lab
        .ctx
        .verify_tx(&tx, LIMIT)
        .expect("market funded from a Factory payout");
    for i in 1..6 {
        assert_eq!(tx.outputs().get(i).unwrap().lock(), s.wallets[1]);
    }
}

#[test]
fn allocations_are_derived_from_opening_and_capacity_is_conserved() {
    let mut terms = Terms {
        delay: 48,
        keys: [1u8, 2].map(|n| {
            SigningKey::from_slice(&[n; 32])
                .unwrap()
                .verifying_key()
                .to_sec1_point(true)
                .as_bytes()
                .try_into()
                .unwrap()
        }),
        owners: [[7; 32], [8; 32]],
        funds: [400 * CKB, 500 * CKB],
        lots: (0..4)
            .map(|i| Lot {
                seller: i % 2,
                price: 100 * CKB,
                pair: [i + 1; 32],
            })
            .collect(),
    };
    assert_eq!(terms.initial().unwrap().beneficiaries, 10);
    for mask in 0..16u8 {
        let body = terms.allocate(42, mask).unwrap();
        assert_eq!(body.balances.iter().sum::<u64>(), 900 * CKB);
        assert_eq!(
            body.balances[0],
            (200 + 100 * u64::from(mask.count_ones())) * CKB
        );
        let data = terms.data(true, body).unwrap();
        assert_eq!(parse_state(&data).unwrap(), (terms.clone(), true, body));
        for i in 0..data.len() {
            assert!(parse_state(&data[..i]).is_err());
        }
    }
    assert!(terms.allocate(1, 16).is_err());
    assert!(terms.allocate(0, 0).is_err());
    let mut duplicate = terms.clone();
    duplicate.lots[1] = duplicate.lots[0];
    assert!(duplicate.validate().is_err());
    terms.funds = [u64::MAX, 1];
    assert!(terms.validate().is_err());
}

#[cfg(feature = "growth")]
#[path = "evolution.rs"]
mod evolution;
