use super::model::*;
use morph_core::factory_right_sparse_root;

#[test]
fn funding_and_every_open_epoch_have_permissionless_authenticated_fallback() {
    let ps = parties();
    let mut initial = initial_state(&ps);
    let root_auth = root_funding_authorization(&initial, &ps).unwrap();
    assert_eq!(
        verify_root_funding_authorization(&initial, &root_auth, &ps),
        Ok(()),
        "Morph root-funding digest authenticates the initial allocation"
    );
    let before_open = initial.clone();
    assert_eq!(
        open_initial_epoch_from_root_funding(
            &mut initial,
            &root_auth,
            FeeInput {
                external_cell: false,
                capacity: 0
            },
            &ps
        ),
        Err(ModelError::MissingExternalFee)
    );
    assert_eq!(initial, before_open);
    open_initial_epoch_from_root_funding(&mut initial, &root_auth, FEE_OK, &ps).unwrap();
    let before = initial.clone();
    assert_eq!(
        publish_fallback(
            &mut initial,
            10,
            FeeInput {
                external_cell: false,
                capacity: 0
            }
        ),
        Err(ModelError::MissingExternalFee)
    );
    assert_eq!(initial, before);
    publish_fallback(&mut initial, 10, FEE_OK).unwrap();
    assert_eq!(initial.phase, Phase::Challenging);
    assert_eq!(initial.selected_sequence, 0);
    assert_eq!(initial.rights, allocation([3000 * CKB; 3]));
    assert_eq!(initial.custody, before.custody);

    // Later canonical state still has the same fixed roster. All members authorize the new epoch,
    // then one member disappears before any sequence-1 certificate is complete.
    let (mut later, old_ctx) = first_resolved_scenario(&ps);
    withdraw_alice_2k(&mut later, &ps).unwrap();
    materialise_bob_1k(&mut later, &ps).unwrap();
    let opening_allocation = later.rights.clone();
    let opening_custody = later.custody.clone();
    let roster = later.members;
    let next = proposed_epoch_context(&later, &ps).unwrap();
    let auth = sign_opening(&later, &next, &ps);
    open_epoch(&mut later, next.clone(), &auth, FEE_OK, &ps).unwrap();
    assert_eq!(later.members, roster);
    assert_eq!(later.custody, opening_custody);
    assert_eq!(later.rights, opening_allocation);
    assert_eq!(
        next.opening_custody_commitment,
        opening_custody.commitment()
    );
    assert_eq!(
        next.opening_rights_root,
        factory_right_sparse_root(&opening_allocation).unwrap()
    );
    let old_cert = certificate_for(
        &old_ctx,
        4,
        allocation([2000 * CKB, 4000 * CKB, 3000 * CKB]),
        &ps,
    );
    let before = later.clone();
    assert_eq!(
        publish(&mut later, &old_cert, 20, FEE_OK),
        Err(ModelError::WrongEpoch)
    );
    assert_eq!(later, before);
    // No sequence-1 certificate is completed; the signed opening allocation is published with only an external fee.
    publish_fallback(&mut later, 20, FEE_OK).unwrap();
    assert_eq!(later.rights, opening_allocation);
    assert_eq!(later.selected_sequence, 0);
    assert_eq!(later.phase, Phase::Challenging);
    assert!(later.canonical_revision > before.canonical_revision);
    assert_eq!(later.members, [ALICE, BOB, CHARLIE]);
}
