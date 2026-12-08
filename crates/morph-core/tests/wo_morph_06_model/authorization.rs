use super::model::*;

#[test]
fn opening_requires_ordered_n_of_n_and_signer_reservations_survive_restart() {
    let ps = parties();
    let mut s = initial_state(&ps);
    let ctx = proposed_epoch_context(&s, &ps).unwrap();
    let opening = sign_opening(&s, &ctx, &ps);
    let mut bad = opening.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    let before = s.clone();
    assert_eq!(
        open_epoch(&mut s, ctx.clone(), &bad, FEE_OK, &ps),
        Err(ModelError::InvalidSignature)
    );
    assert_eq!(s, before);
    assert_eq!(
        open_epoch(
            &mut s,
            ctx.clone(),
            &opening,
            FeeInput {
                external_cell: false,
                capacity: 0
            },
            &ps
        ),
        Err(ModelError::MissingExternalFee)
    );
    assert_eq!(s, before);
    open_epoch(&mut s, ctx.clone(), &opening, FEE_OK, &ps).unwrap();
    let rights = allocation([3000 * CKB, 3000 * CKB, 3000 * CKB]);
    let mut journals: [SignerJournal; 3] = std::array::from_fn(|_| SignerJournal::default());
    let first = sign_certificate_journaled(&ctx, 1, rights.clone(), &ps, &mut journals).unwrap();
    let mut wrong_deployment = ctx.clone();
    wrong_deployment.deployment[0] ^= 1;
    assert_eq!(
        verify_certificate(&first, &wrong_deployment, &s.members),
        Err(ModelError::InvalidSignature)
    );
    assert_eq!(
        verify_certificate(&first, &ctx, &[ALICE, CHARLIE, BOB]),
        Err(ModelError::InvalidSignature)
    );
    let persisted = journals[0].durable_roundtrip();
    assert_eq!(persisted, journals[0]);
    let conflict = sign_certificate_journaled(
        &ctx,
        1,
        allocation([2500 * CKB, 3500 * CKB, 3000 * CKB]),
        &ps,
        &mut [persisted, journals[1].clone(), journals[2].clone()],
    );
    assert!(matches!(conflict, Err(ModelError::Equivocation)));
    publish(&mut s, &first, 5, FEE_OK).unwrap();
    let conflict_cert = certificate_for(
        &ctx,
        1,
        allocation([2500 * CKB, 3500 * CKB, 3000 * CKB]),
        &ps,
    );
    assert!(
        verify_certificate(&conflict_cert, &ctx, &s.members).is_ok(),
        "adversarial conflicting cert is cryptographically valid"
    );
    let before = s.clone();
    assert_eq!(
        publish(&mut s, &conflict_cert, 6, FEE_OK),
        Err(ModelError::SequenceNotHigher)
    );
    assert_eq!(s, before);
}
