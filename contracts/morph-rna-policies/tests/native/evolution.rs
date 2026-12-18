use super::*;
use live::{Journal, witness_index};

impl Sale {
    fn joint(&self, book: &Journal, op: u8) -> Vec<u8> {
        let mut sigs = vec![];
        if op == PUBLISH || op == CLOSE {
            let point = (op == CLOSE).then(|| self.state.as_slice().try_into().unwrap());
            let digest = book
                .head(&self.terms)
                .unwrap()
                .digest(&self.terms, &self.ty, point)
                .unwrap();
            for k in &self.keys {
                let sig: Signature = k.sign_prehash(&digest).unwrap();
                sigs.extend_from_slice(&sig.to_bytes());
            }
        }
        book.control(op, &sigs).unwrap()
    }

    fn candidate(&mut self, book: &Journal, op: u8, since: u64) -> TransactionView {
        let auth = self.joint(book, op);
        self.resolve(book, op, since, auth)
    }

    fn resolve(&mut self, book: &Journal, op: u8, since: u64, control: Vec<u8>) -> TransactionView {
        let head = book.head(&self.terms).unwrap();
        let mut witnesses = vec![Bytes::new().pack(); self.assets.len() + 1];
        witnesses[0] = control.pack();
        for slot in 0..self.terms.lots.len() {
            let batch = book.batch(slot).unwrap();
            if !batch.is_empty() {
                witnesses[witness_index(slot)] = WitnessArgs::new_builder()
                    .input_type(Some(Bytes::from(batch.encode())).pack())
                    .build()
                    .as_bytes()
                    .pack();
            }
        }
        if op == PUBLISH || op == START {
            let (state, _) = self.lab.ctx.get_cell(&self.state).unwrap();
            let tx = TransactionBuilder::default()
                .input(input(&self.state))
                .cell_deps(
                    self.assets
                        .iter()
                        .map(|p| CellDep::new_builder().out_point(p.clone()).build()),
                )
                .cell_deps(self.lab.deps.clone())
                .output(state)
                .output_data(head.data(&self.terms, true).unwrap().pack())
                .set_witnesses(witnesses)
                .build();
            return self.lab.ctx.complete_tx(tx);
        }
        let tx = self.close(head.allocation, FINAL, since);
        let mut data = tx.outputs_data().into_iter().collect::<Vec<_>>();
        for slot in 0..self.terms.lots.len() {
            let (rna, bytes) = self.lab.ctx.get_cell(&self.assets[slot * 2 + 1]).unwrap();
            let args = RnaArgs::parse(&rna.type_().to_opt().unwrap().args().raw_data()).unwrap();
            let opening = Checkpoint::parse(&bytes).unwrap();
            let checkpoint = book
                .batch(slot)
                .unwrap()
                .replay(&args, opening, |_, _, _| Ok(()))
                .unwrap();
            data[3 + slot * 2] = checkpoint.encode().as_slice().pack();
        }
        tx.as_advanced_builder()
            .set_outputs_data(data)
            .set_witnesses(witnesses)
            .build()
    }
}

fn change(j: &mut Journal, slot: usize, meter: &mut Meter, action: &[u8]) {
    let after = meter.apply(action).unwrap();
    j.advance(
        slot,
        Event {
            before: &meter.encode(),
            after: &after.encode(),
            action,
            evidence: &[],
        },
    )
    .unwrap();
    *meter = after;
}

#[test]
#[ignore = "requires scripts/test-rna.sh"]
fn training_and_sale_on_the_same_signed_path() {
    let mut s = Sale::meter(1, None, true);
    let mut meter = Meter::NEW.apply(&[1, 120, 0]).unwrap();
    let mut journal = Journal::default();
    change(&mut journal, 0, &mut meter, &[2]);
    let older = s.candidate(&journal, PUBLISH, 0);
    let mut illegal = journal.clone();
    illegal
        .advance(
            0,
            Event {
                before: &meter.encode(),
                after: &meter.encode(),
                action: &[1, 4, 0],
                evidence: &[],
            },
        )
        .unwrap();
    for op in [PUBLISH, CLOSE] {
        let tx = s.candidate(&illegal, op, 0);
        s.reject(&tx);
    }
    journal.move_to(1).unwrap();
    change(&mut journal, 0, &mut meter, &[1, 25, 0]);
    let coop = s.candidate(&journal, CLOSE, 0);
    s.lab
        .ctx
        .verify_tx(&coop, LIMIT)
        .expect("joint payment plus progression");
    s.accept(&older);
    let publish = s.candidate(&journal, PUBLISH, 0);
    s.accept(&publish);
    let last = s.candidate(&journal, FINAL, relative_block_since(24).unwrap());
    s.lab
        .ctx
        .verify_tx(&last, LIMIT)
        .expect("offline payout and growth");
    assert_eq!(last.outputs().as_slice(), coop.outputs().as_slice());
    assert_eq!(
        last.outputs_data().as_slice(),
        coop.outputs_data().as_slice()
    );
    let head = Checkpoint::parse(&last.outputs_data().get(3).unwrap().raw_data()).unwrap();
    assert_eq!(head.state_root, state_root(&meter.encode()));
    assert_eq!(head.revision, 3);
    assert_eq!(last.outputs().get(3).unwrap().lock(), s.wallets[1]);
}

#[test]
#[ignore = "requires the growth binaries"]
fn signed_issuer_evidence_is_scoped_to_the_frozen_outpoint() {
    let key = SigningKey::from_slice(&[15; 32]).unwrap();
    let id = issuer_id(
        key.verifying_key()
            .to_sec1_point(true)
            .as_bytes()
            .try_into()
            .unwrap(),
    );
    let lab = Lab::using::<MeterPolicy>(METER, Verification::Attested(id), true);
    let mut sale = Sale::fund_pair(1, None, true, lab);
    let before = Meter::NEW;
    let after = before.apply(&[1, 22, 0]).unwrap();
    let step = Event {
        before: &before.encode(),
        after: &after.encode(),
        action: &[1, 22, 0],
        evidence: &[],
    };
    let head = sale.lab.head.successor(&sale.lab.args, step).unwrap();
    let stale = sign(&key, &sale.lab, head);
    let mut unsigned = Journal::default();
    unsigned.advance(0, step).unwrap();
    let mut other = Journal::default();
    other
        .advance(
            0,
            Event {
                evidence: &stale,
                ..step
            },
        )
        .unwrap();
    for bad in [other, unsigned] {
        for op in [PUBLISH, CLOSE] {
            let tx = sale.candidate(&bad, op, 0);
            sale.reject(&tx);
        }
    }
    sale.lab.rna = sale.assets[1].clone();
    let approval = sign(&key, &sale.lab, head);
    let mut book = Journal::default();
    book.advance(
        0,
        Event {
            evidence: &approval,
            ..step
        },
    )
    .unwrap();
    book.move_to(1).unwrap();
    let tx = sale.candidate(&book, PUBLISH, 0);
    sale.accept(&tx);
    let exit = sale.candidate(&book, FINAL, relative_block_since(24).unwrap());
    sale.lab.ctx.verify_tx(&exit, LIMIT).unwrap();
}

#[test]
#[ignore = "requires the growth binaries"]
fn two_assets_keep_distinct_successors_and_recover_the_identical_signed_package() {
    let mut s = Sale::meter(2, None, true);
    let mut a = Meter::NEW.apply(&[1, 120, 0]).unwrap();
    let mut b = Meter::NEW;
    let mut path = Journal::default();
    change(&mut path, 0, &mut a, &[3, 2]);
    let first = s.candidate(&path, PUBLISH, 0);
    s.accept(&first);
    let mut fork = Journal::default();
    fork.move_to(1).unwrap();
    change(
        &mut fork,
        0,
        &mut Meter::NEW.apply(&[1, 120, 0]).unwrap(),
        &[3, 2],
    );
    for op in [PUBLISH, CLOSE] {
        let tx = s.candidate(&fork, op, 0);
        s.reject(&tx);
    }
    path.move_to(1).unwrap();
    change(&mut path, 1, &mut b, &[1, 30, 0]);
    change(&mut path, 0, &mut a, &[2]);
    let bytes = path.encode().unwrap();
    for n in 0..bytes.len() {
        assert!(Journal::parse(&bytes[..n]).is_err());
    }
    let recovered = Journal::parse(&bytes).unwrap();
    let signed = s.joint(&path, PUBLISH);
    let valid = s.resolve(&recovered, PUBLISH, 0, signed);
    let mut missing = valid.witnesses().into_iter().collect::<Vec<_>>();
    missing[4] = Bytes::new().pack();
    s.reject(&valid.as_advanced_builder().set_witnesses(missing).build());
    let mut deps = valid.cell_deps().into_iter().collect::<Vec<_>>();
    deps.swap(1, 3);
    s.reject(&valid.as_advanced_builder().set_cell_deps(deps).build());
    s.accept(&valid);
    let last = s.candidate(&recovered, FINAL, relative_block_since(24).unwrap());
    let mut changed = last.outputs_data().into_iter().collect::<Vec<_>>();
    changed.swap(3, 5);
    s.reject(&last.as_advanced_builder().set_outputs_data(changed).build());
    let mut wrong = last.witnesses().into_iter().collect::<Vec<_>>();
    wrong.swap(2, 4);
    s.reject(&last.as_advanced_builder().set_witnesses(wrong).build());
    s.lab.ctx.verify_tx(&last, LIMIT).expect("two-lot close");
    for (slot, meter, party) in [(0, a, 1), (1, b, 0)] {
        let n = 3 + slot * 2;
        let head = Checkpoint::parse(&last.outputs_data().get(n).unwrap().raw_data()).unwrap();
        assert_eq!(head.state_root, state_root(&meter.encode()));
        assert_eq!(last.outputs().get(n).unwrap().lock(), s.wallets[party]);
    }
}

#[test]
#[ignore = "requires the growth binaries"]
fn refund_and_sale_without_application_events_keep_the_original_checkpoint() {
    let mut sale = Sale::meter(1, None, true);
    let mut path = Journal::default();
    let start = sale.candidate(&path, START, 0);
    sale.accept(&start);
    let twice = sale.candidate(&path, START, 0);
    sale.reject(&twice);
    let since = relative_block_since(24).unwrap();
    let refund = sale.candidate(&path, FINAL, since);
    sale.lab.ctx.verify_tx(&refund, LIMIT).unwrap();
    path.move_to(1).unwrap();
    let paid = sale.candidate(&path, PUBLISH, 0);
    sale.accept(&paid);
    let late = sale.candidate(&Journal::default(), FINAL, since);
    sale.reject(&late);
    let final_tx = sale.candidate(&path, FINAL, since);
    sale.lab.ctx.verify_tx(&final_tx, LIMIT).unwrap();
    assert_eq!(final_tx.outputs_data().get(3), refund.outputs_data().get(3));
    assert_eq!(final_tx.outputs().get(3).unwrap().lock(), sale.wallets[1]);
    assert_eq!(refund.outputs().get(3).unwrap().lock(), sale.wallets[0]);
}

#[test]
#[ignore = "requires scripts/test-rna.sh --factory"]
fn from_factory_to_four_active_lots_at_the_journal_limit() {
    let raw = fs::read(std::env::var_os("MORPH_TEST_RNA_RELEASE").unwrap()).unwrap();
    let release = ckb_testtool::ckb_types::packed::Transaction::from_slice(&raw)
        .unwrap()
        .into_view();
    let mut sale = Sale::meter(4, Some(release), true);
    let mut meters = [Meter::NEW; 4];
    meters[0] = Meter::NEW.apply(&[1, 120, 0]).unwrap();
    let mut path = Journal::default();
    for (i, m) in meters.iter_mut().enumerate() {
        change(&mut path, i, m, &[1, 5 + i as u8, 0]);
    }
    path.move_to(1).unwrap();
    let stale = sale.candidate(&path, PUBLISH, 0);
    sale.accept(&stale);
    // Move all four to the buyer and exercise the remaining history
    // budget without changing the final price.
    for _ in 0..11 {
        path.move_to(15).unwrap();
        path.move_to(1).unwrap();
    }
    path.move_to(15).unwrap();
    for (i, m) in meters.iter_mut().enumerate() {
        change(&mut path, i, m, &[2]);
    }
    assert_eq!(path.turns().len(), 32);
    assert!(path.move_to(0).is_err());
    let head = path.head(&sale.terms).unwrap();
    assert_eq!(head.allocation.balances, [1000 * CKB, 100 * CKB]);
    let coop = sale.candidate(&path, CLOSE, 0);
    sale.lab.ctx.verify_tx(&coop, LIMIT).unwrap();
    let publish = sale.candidate(&path, PUBLISH, 0);
    sale.accept(&publish);
    let exit = sale.candidate(&path, FINAL, relative_block_since(24).unwrap());
    let cycles = sale
        .lab
        .ctx
        .verify_tx(&exit, LIMIT)
        .expect("four active lots");
    println!("Factory-funded growth finalization used {cycles} cycles");
    assert_eq!(exit.outputs().as_slice(), coop.outputs().as_slice());
    assert_eq!(
        exit.outputs_data().as_slice(),
        coop.outputs_data().as_slice()
    );
    for (i, meter) in meters.iter().enumerate() {
        let j = 3 + 2 * i;
        let data = exit.outputs_data().get(j).unwrap().raw_data();
        let head = Checkpoint::parse(&data).unwrap();
        assert_eq!(head.state_root, state_root(&meter.encode()));
        assert_eq!(head.revision, if i == 0 { 3 } else { 2 });
        assert_eq!(exit.outputs().get(j).unwrap().lock(), sale.wallets[1]);
        assert_eq!(exit.outputs().get(j - 1).unwrap().lock(), sale.wallets[1]);
    }
}

#[test]
#[ignore = "requires the growth binaries"]
fn blueprint_optimality_is_required_even_when_both_parties_sign() {
    use morph_rna_policies::LayoutPolicy;
    let mut sale = Sale::fund_pair(1, None, true, layout::published(true));
    let (solution, proof) = LayoutPolicy::solve(layout::MATRIX).unwrap();
    let journal = |after: &[u8], action: &[u8]| {
        let mut log = Journal::default();
        log.advance(
            0,
            Event {
                before: layout::MATRIX,
                after,
                action,
                evidence: &[],
            },
        )
        .unwrap();
        log.move_to(1).unwrap();
        log
    };
    // A real permutation with the correct sum, but an inferior assignment.
    let mut inferior = solution.clone();
    inferior[34..].copy_from_slice(&[6, 0, 0, 1, 2]);
    for bad in [
        journal(&inferior, &proof),
        journal(&solution, &[2, 0, 0, 0, 0, 0, 0]),
    ] {
        for op in [PUBLISH, CLOSE] {
            let tx = sale.candidate(&bad, op, 0);
            sale.reject(&tx);
        }
    }
    let log = journal(&solution, &proof);
    let coop = sale.candidate(&log, CLOSE, 0);
    let cycles = sale.lab.ctx.verify_tx(&coop, LIMIT).unwrap();
    println!("Layout cooperative exit used {cycles} cycles");
    let publication = sale.candidate(&log, PUBLISH, 0);
    sale.accept(&publication);
    let exit = sale.candidate(&log, FINAL, relative_block_since(24).unwrap());
    let cycles = sale.lab.ctx.verify_tx(&exit, LIMIT).unwrap();
    println!("Layout finalization used {cycles} cycles");
    assert_eq!(exit.outputs().as_slice(), coop.outputs().as_slice());
    assert_eq!(
        exit.outputs_data().as_slice(),
        coop.outputs_data().as_slice()
    );
    let delivered = Checkpoint::parse(&exit.outputs_data().get(3).unwrap().raw_data()).unwrap();
    assert_eq!(delivered.revision, 2);
    assert_eq!(delivered.state_root, state_root(&solution));
    assert_eq!(exit.outputs().get(3).unwrap().lock(), sale.wallets[1]);
}
