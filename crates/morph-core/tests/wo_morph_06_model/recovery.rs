use super::model::*;

#[test]
fn withheld_certificates_incomplete_child_receipts_and_controlled_rollback_are_explicit() {
    let ps = parties();
    let mut s = initial_state(&ps);
    let ctx = proposed_epoch_context(&s, &ps).unwrap();
    let open = sign_opening(&s, &ctx, &ps);
    open_epoch(&mut s, ctx.clone(), &open, FEE_OK, &ps).unwrap();
    let mut journals: [SignerJournal; 3] = std::array::from_fn(|_| SignerJournal::default());
    let seq1 = sign_certificate_journaled(
        &ctx,
        1,
        allocation([3500 * CKB, 2500 * CKB, 3000 * CKB]),
        &ps,
        &mut journals,
    )
    .unwrap();
    publish(&mut s, &seq1, 5, FEE_OK).unwrap();
    let seq2 = sign_certificate_journaled(
        &ctx,
        2,
        allocation([2500 * CKB, 3500 * CKB, 3000 * CKB]),
        &ps,
        &mut journals,
    )
    .unwrap();
    publish(&mut s, &seq2, 8, FEE_OK).unwrap();
    let seq3 = sign_certificate_journaled(
        &ctx,
        3,
        allocation([2000 * CKB, 4000 * CKB, 3000 * CKB]),
        &ps,
        &mut journals,
    )
    .unwrap();
    assert!(verify_certificate(&seq3, &ctx, &s.members).is_ok());
    // Every signer has a durable sequence reservation, but the assembler withholds the complete receipt from Alice and Bob.
    let durable = journals[2].durable_roundtrip();
    assert_eq!(durable, journals[2]);
    let receipts: [Option<Certificate>; 3] = [None, None, Some(seq3.clone())];
    assert!(receipts[0].is_none());
    assert!(receipts[1].is_none());
    assert!(verify_certificate(receipts[2].as_ref().unwrap(), &ctx, &s.members).is_ok());
    assert_eq!(
        s.selected_sequence, 2,
        "a watcher without the final receipt cannot publish it"
    );
    assert_eq!(
        s.rights, seq2.rights,
        "no unconditional latest-state guarantee is modeled"
    );

    // Controlled rollback restores the prior canonical state; replay needs a fresh fee and restarts maturity.
    let confirmed_seq2 = s.clone();
    publish(&mut s, &seq3, 20, FEE_OK).unwrap();
    assert_eq!(s.maturity_height, Some(32));
    let mut rolled_back = confirmed_seq2;
    let before = rolled_back.clone();
    assert_eq!(
        publish(
            &mut rolled_back,
            &seq3,
            21,
            FeeInput {
                external_cell: false,
                capacity: 0
            }
        ),
        Err(ModelError::MissingExternalFee)
    );
    assert_eq!(rolled_back, before);
    publish(&mut rolled_back, &seq3, 21, FEE_OK).unwrap();
    assert_eq!(rolled_back.maturity_height, Some(33));
    assert_ne!(rolled_back.canonical_revision, before.canonical_revision);

    // Child recovery authorization and private-exit delivery are ECDSA checked, not fixture booleans.
    let mut resolved = first_resolved_scenario(&ps).0;
    let child_parties = child_parties();
    let exit = [94; 32];
    let evidence = make_child_evidence(&resolved, BOB, 1000 * CKB, exit, child_parties);
    let bob_proof = compact_proof(&resolved, BOB);
    let auth = child_touch(&resolved, BOB, 1000 * CKB, &evidence, &ps[1]).unwrap();
    let mut incomplete = evidence.clone();
    incomplete.delivery_receipts[1][0] ^= 1;
    let before = resolved.clone();
    assert_eq!(
        create_child(
            &mut resolved,
            BOB,
            1000 * CKB,
            &bob_proof,
            &incomplete,
            &auth,
            FEE_OK,
            &ps
        ),
        Err(ModelError::IncompleteChildEvidence)
    );
    assert_eq!(resolved, before);
    let child = create_child(
        &mut resolved,
        BOB,
        1000 * CKB,
        &bob_proof,
        &evidence,
        &auth,
        FEE_OK,
        &ps,
    )
    .unwrap();
    assert_eq!(child.custody.business(), (1000 * CKB) as u64);
}

#[test]
fn rejected_overflow_transitions_leave_canonical_state_unchanged() {
    let ps = parties();
    let mut s = initial_state(&ps);
    s.canonical_revision = u64::MAX;
    let ctx = proposed_epoch_context(&s, &ps).unwrap();
    let open = sign_opening(&s, &ctx, &ps);
    let before = s.clone();
    assert_eq!(
        open_epoch(&mut s, ctx.clone(), &open, FEE_OK, &ps),
        Err(ModelError::ArithmeticOverflow)
    );
    assert_eq!(s, before);

    let (mut s, _) = first_resolved_scenario(&ps);
    let intent = [95; 32];
    let auth = sign_touch_for(&s, b"reduced-deposit", BOB, u128::MAX, intent, &ps[1]);
    let before = s.clone();
    assert_eq!(
        deposit(&mut s, BOB, u128::MAX, intent, &auth, FEE_OK, &ps),
        Err(ModelError::ArithmeticOverflow)
    );
    assert_eq!(s, before);
}
