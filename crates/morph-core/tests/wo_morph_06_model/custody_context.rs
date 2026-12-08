use super::model::*;
use morph_core::factory_right_sparse_root;

#[test]
fn successor_epoch_inherits_post_withdrawal_child_custody_and_deposit_updates_outpoints() {
    let ps = parties();
    let (mut s, old_epoch) = first_resolved_scenario(&ps);
    let initial_commitment = s.custody.commitment();
    let initial_outpoint = s.custody.outpoints[0].clone();
    let bob_pre_exit_proof = compact_proof(&s, BOB);
    assert!(verify_proof(s.rights_root, &bob_pre_exit_proof));
    let alice_proof = withdraw_alice_2k(&mut s, &ps).unwrap();
    assert_eq!(alice_proof.right.quantity, 2000 * CKB);
    assert_eq!(s.custody.business(), (7000 * CKB) as u64);
    assert_eq!(s.custody.reserve(), VAULT_FLOOR);
    assert_eq!(s.custody.state_carrier, STATE_CARRIER);
    assert_ne!(s.custody.commitment(), initial_commitment);
    assert_ne!(s.custody.outpoints[0], initial_outpoint);
    assert!(!verify_proof(s.rights_root, &bob_pre_exit_proof));
    assert_eq!(s.rights, allocation([0, 4000 * CKB, 3000 * CKB]));

    let child_source_root = s.rights_root;
    let (child, bob_proof) = materialise_bob_1k(&mut s, &ps).unwrap();
    assert_eq!(bob_proof.right.id, claim(BOB, 0).id);
    assert_eq!(bob_proof.right.quantity, 4000 * CKB);
    assert!(verify_proof(child_source_root, &bob_proof));
    assert!(
        !verify_proof(s.rights_root, &bob_proof),
        "the consumed pre-child proof must not authorize against the reduced successor root"
    );
    let bob_successor_proof = compact_proof(&s, BOB);
    assert_eq!(bob_successor_proof.right.quantity, 3000 * CKB);
    assert!(verify_proof(s.rights_root, &bob_successor_proof));
    assert_eq!(child.custody.business(), (1000 * CKB) as u64);
    assert_eq!(child.custody.reserve(), VAULT_FLOOR);
    assert_eq!(child.child_rights, [500 * CKB, 500 * CKB]);
    assert_eq!(child.external_capacity, VAULT_FLOOR + STATE_CARRIER);
    assert_eq!(s.custody.business(), (6000 * CKB) as u64);
    assert_eq!(s.rights, allocation([0, 3000 * CKB, 3000 * CKB]));
    validate_backing(&s.rights, s.rights_root, &s.members, &s.custody).unwrap();
    assert_eq!(
        2000 * CKB + 1000 * CKB + u128::from(s.custody.business()),
        9000 * CKB
    );
    assert_ne!(s.custody.commitment(), initial_commitment);
    assert_ne!(s.custody.outpoints[0], initial_outpoint);
    assert_ne!(s.rights_root, old_epoch.opening_rights_root);
    assert_eq!(s.rights_root, factory_right_sparse_root(&s.rights).unwrap());
    assert!(
        s.members.contains(&ALICE),
        "withdrawn Alice stays in the fixed roster"
    );

    let prior_revision = s.canonical_revision;
    let prior_state_outpoint = s.outpoint.clone();
    let old_exact_approval = sign_exact_transaction_approval(&s, [97; 32], &ps).unwrap();
    let next = proposed_epoch_context(&s, &ps).unwrap();
    let stale_bob_proof = compact_proof(&s, BOB);
    let stale_bob_auth = sign_touch_for(&s, b"reduced-release", BOB, 1000 * CKB, [96; 32], &ps[1]);
    assert_eq!(next.opening_state_outpoint, prior_state_outpoint);
    assert_eq!(
        next.opening_rights_root,
        factory_right_sparse_root(&s.rights).unwrap()
    );
    assert_eq!(next.opening_custody_commitment, s.custody.commitment());
    assert_ne!(next.epoch_id, old_epoch.epoch_id);
    let opening = sign_opening(&s, &next, &ps);
    let old_opening = sign_opening(&s, &old_epoch, &ps);
    let before_replay = s.clone();
    assert_eq!(
        open_epoch(&mut s, old_epoch.clone(), &old_opening, FEE_OK, &ps),
        Err(ModelError::WrongEpoch)
    );
    assert_eq!(s, before_replay);
    let mut conflicting = next.clone();
    conflicting.opening_rights_root[0] ^= 1;
    let before = s.clone();
    assert_eq!(
        open_epoch(&mut s, conflicting, &opening, FEE_OK, &ps),
        Err(ModelError::WrongEpoch)
    );
    assert_eq!(s, before);
    open_epoch(&mut s, next.clone(), &opening, FEE_OK, &ps).unwrap();
    assert_ne!(
        s.outpoint, prior_state_outpoint,
        "opening consumes and replaces the canonical State OutPoint"
    );
    assert_eq!(s.custody.business(), (6000 * CKB) as u64);
    assert_eq!(s.custody.commitment(), next.opening_custody_commitment);
    assert_eq!(s.canonical_revision, prior_revision + 1);
    assert_eq!(s.selected_sequence, 0);
    assert!(root_header_is_306_bytes(&s, &ps));

    // Complete this epoch permissionlessly, mature, then exercise a real updated CKB custody commitment on deposit.
    publish_fallback(&mut s, 40, FEE_OK).unwrap();
    let due = s.maturity_height.unwrap();
    mature(&mut s, due, FEE_OK).unwrap();
    let successor = s.clone();
    assert_eq!(
        verify_exact_transaction_approval(&s, &old_exact_approval, &ps),
        Err(ModelError::WrongEpoch),
        "Morph's signed exact-body approval is tied to the consumed State OutPoint and revision"
    );
    assert_eq!(
        withdraw(
            &mut s,
            BOB,
            1000 * CKB,
            [96; 32],
            &stale_bob_proof,
            &stale_bob_auth,
            FEE_OK,
            &ps
        ),
        Err(ModelError::InvalidTouchAuthority)
    );
    assert_eq!(
        s, successor,
        "approval against the consumed pre-open State cannot affect its successor"
    );
    let old_commit = s.custody.commitment();
    let old_vault = s.custody.outpoints[0].clone();
    let intent = [93; 32];
    let auth = sign_touch_for(&s, b"reduced-deposit", BOB, 100 * CKB, intent, &ps[1]);
    deposit(&mut s, BOB, 100 * CKB, intent, &auth, FEE_OK, &ps).unwrap();
    assert_eq!(s.custody.business(), (6100 * CKB) as u64);
    assert_eq!(s.rights, allocation([0, 3100 * CKB, 3000 * CKB]));
    assert_ne!(s.custody.commitment(), old_commit);
    assert_ne!(s.custody.outpoints[0], old_vault);
    assert_eq!(s.canonical_revision, prior_revision + 4);
}
