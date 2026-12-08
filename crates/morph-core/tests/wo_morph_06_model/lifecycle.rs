use super::model::*;

#[test]
fn lifecycle_accepts_sequence_one_and_restarts_maturity_on_higher_correction() {
    let ps = parties();
    let mut s = initial_state(&ps);
    let custody = s.custody.clone();
    let carrier = s.custody.state_carrier;
    let ctx = proposed_epoch_context(&s, &ps).unwrap();
    let opening = sign_opening(&s, &ctx, &ps);
    open_epoch(&mut s, ctx.clone(), &opening, FEE_OK, &ps).unwrap();
    assert_eq!(s.selected_sequence, 0);
    assert_eq!(s.canonical_revision, 2);
    let premature_proof = compact_proof(&s, ALICE);
    let premature_auth =
        sign_touch_for(&s, b"reduced-release", ALICE, 2000 * CKB, [98; 32], &ps[0]);
    let before_premature = s.clone();
    assert_eq!(
        withdraw(
            &mut s,
            ALICE,
            2000 * CKB,
            [98; 32],
            &premature_proof,
            &premature_auth,
            FEE_OK,
            &ps
        ),
        Err(ModelError::WrongPhase)
    );
    assert_eq!(s, before_premature);
    let first = certificate_for(
        &ctx,
        1,
        allocation([3500 * CKB, 2500 * CKB, 3000 * CKB]),
        &ps,
    );
    assert!(verify_certificate(&first, &ctx, &s.members).is_ok());
    publish(&mut s, &first, 10, FEE_OK).unwrap();
    assert_eq!(
        s.selected_sequence, 1,
        "sequence 1 is valid from OPEN sequence zero"
    );
    assert_eq!(s.maturity_height, Some(22));
    let higher = certificate_for(
        &ctx,
        2,
        allocation([2500 * CKB, 3500 * CKB, 3000 * CKB]),
        &ps,
    );
    let before_no_fee = s.clone();
    assert_eq!(
        publish(
            &mut s,
            &higher,
            14,
            FeeInput {
                external_cell: false,
                capacity: 0
            }
        ),
        Err(ModelError::MissingExternalFee)
    );
    assert_eq!(s, before_no_fee);
    publish(&mut s, &higher, 14, FEE_OK).unwrap();
    assert_eq!(s.selected_sequence, 2);
    assert_eq!(s.maturity_height, Some(26));
    let after_higher = s.clone();
    assert_eq!(
        publish(&mut s, &first, 15, FEE_OK),
        Err(ModelError::SequenceNotHigher),
        "an older signed certificate cannot replace the selected allocation"
    );
    assert_eq!(s, after_higher);
    let before = s.clone();
    assert_eq!(mature(&mut s, 25, FEE_OK), Err(ModelError::Premature));
    assert_eq!(s, before);
    assert_eq!(
        mature(
            &mut s,
            26,
            FeeInput {
                external_cell: false,
                capacity: 0
            }
        ),
        Err(ModelError::MissingExternalFee)
    );
    assert_eq!(s, before);
    mature(&mut s, 26, FEE_OK).unwrap();
    assert_eq!(s.phase, Phase::Resolved);
    assert_eq!(s.custody, custody);
    assert_eq!(s.custody.state_carrier, carrier);
    assert!(s.canonical_revision > before.canonical_revision);
    assert_eq!(s.rights, higher.rights);
    assert_eq!(s.rights_root, higher.root);
    assert_ne!(
        s.outpoint, before.outpoint,
        "maturity creates a new Factory State OutPoint"
    );
}

#[test]
fn correction_height_and_maturity_revision_overflows_are_atomic() {
    let ps = parties();
    let mut s = initial_state(&ps);
    let ctx = proposed_epoch_context(&s, &ps).unwrap();
    let opening = sign_opening(&s, &ctx, &ps);
    open_epoch(&mut s, ctx.clone(), &opening, FEE_OK, &ps).unwrap();
    let cert = certificate_for(&ctx, 1, allocation([3000 * CKB; 3]), &ps);
    let before = s.clone();
    assert_eq!(
        publish(&mut s, &cert, u64::MAX, FEE_OK),
        Err(ModelError::ArithmeticOverflow)
    );
    assert_eq!(s, before);
    publish(&mut s, &cert, 1, FEE_OK).unwrap();
    s.canonical_revision = u64::MAX;
    let before = s.clone();
    let due = s.maturity_height.unwrap();
    assert_eq!(
        mature(&mut s, due, FEE_OK),
        Err(ModelError::ArithmeticOverflow)
    );
    assert_eq!(s, before);
}
