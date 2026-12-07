use super::model::*;

#[test]
fn compact_proofs_prove_exact_leaf_membership_and_stale_or_tampered_proofs_fail() {
    let ps = parties();
    let (mut s, _) = first_resolved_scenario(&ps);
    let proof = compact_proof(&s, ALICE);
    assert_eq!(proof.right.id, claim(ALICE, 0).id);
    assert_eq!(proof.right.quantity, 2000 * CKB);
    assert!(verify_proof(s.rights_root, &proof));
    let mut tampered = proof.clone();
    assert!(!tampered.siblings.is_empty());
    tampered.siblings[0].hash[0] ^= 1;
    assert!(!verify_proof(s.rights_root, &tampered));
    let stale_root = s.rights_root;
    let payout = [88; 32];
    let auth = sign_touch_for(&s, b"reduced-release", ALICE, 2000 * CKB, payout, &ps[0]);
    let before = s.clone();
    assert_eq!(
        withdraw(
            &mut s,
            ALICE,
            2000 * CKB,
            payout,
            &tampered,
            &auth,
            FEE_OK,
            &ps
        ),
        Err(ModelError::InvalidProof)
    );
    assert_eq!(s, before);
    withdraw(
        &mut s,
        ALICE,
        2000 * CKB,
        payout,
        &proof,
        &auth,
        FEE_OK,
        &ps,
    )
    .unwrap();
    assert_ne!(s.rights_root, stale_root);
    assert!(
        !verify_proof(s.rights_root, &proof),
        "pre-withdrawal proof is stale against the successor root"
    );
    let refreshed = compact_proof(&s, ALICE);
    assert_eq!(refreshed.right.quantity, 0);
    assert!(verify_proof(s.rights_root, &refreshed));
    let replay_auth = sign_touch_for(&s, b"reduced-release", ALICE, 2000 * CKB, payout, &ps[0]);
    let after = s.clone();
    assert_eq!(
        withdraw(
            &mut s,
            ALICE,
            2000 * CKB,
            payout,
            &proof,
            &replay_auth,
            FEE_OK,
            &ps
        ),
        Err(ModelError::InvalidProof),
        "fresh authority cannot make a proof from the consumed root executable again"
    );
    assert_eq!(s, after);
    assert_eq!(
        withdraw(
            &mut s,
            ALICE,
            2000 * CKB,
            payout,
            &refreshed,
            &replay_auth,
            FEE_OK,
            &ps
        ),
        Err(ModelError::InvalidProof),
        "the current sparse proof proves Alice has zero remaining claim"
    );
    assert_eq!(s, after);
    assert_eq!(
        withdraw(
            &mut s,
            ALICE,
            2000 * CKB,
            payout,
            &proof,
            &auth,
            FEE_OK,
            &ps
        ),
        Err(ModelError::InvalidTouchAuthority)
    );
    assert_eq!(s, after);
}
