use super::model::*;
use morph_core::{FactoryRightKind, factory_right_sparse_root};

fn opened(ps: &[Party; 3]) -> (State, EpochContext) {
    let mut s = initial_state(ps);
    let c = proposed_epoch_context(&s, ps).unwrap();
    let a = sign_opening(&s, &c, ps);
    open_epoch(&mut s, c.clone(), &a, FEE_OK, ps).unwrap();
    (s, c)
}

#[test]
fn fully_signed_excessive_allocation_is_rejected_by_backing_and_failures_are_atomic() {
    let ps = parties();
    let (mut s, c) = opened(&ps);
    let excessive = certificate_for(&c, 1, allocation([5000 * CKB, 4000 * CKB, 3000 * CKB]), &ps);
    assert!(
        verify_certificate(&excessive, &c, &s.members).is_ok(),
        "the excessive allocation carries valid ordered N-of-N signatures"
    );
    let before = s.clone();
    assert_eq!(
        publish(&mut s, &excessive, 5, FEE_OK),
        Err(ModelError::BackingExceeded)
    );
    assert_eq!(s, before);

    let identities = [
        {
            let mut r = allocation([2000 * CKB, 4000 * CKB, 3000 * CKB]);
            r[0].id.participant = [9; 32];
            r
        },
        {
            let mut r = allocation([2000 * CKB, 4000 * CKB, 3000 * CKB]);
            r[0].id.kind = FactoryRightKind::Balance;
            r
        },
        {
            let mut r = allocation([2000 * CKB, 4000 * CKB, 3000 * CKB]);
            r[0].id.asset_type = Some([8; 32]);
            r
        },
        {
            let mut r = allocation([2000 * CKB, 4000 * CKB, 3000 * CKB]);
            r[0].id.subchannel = [7; 32];
            r
        },
    ];
    for mut rights in identities {
        rights.sort_by(|a, b| a.id.cmp(&b.id));
        let cert = certificate_for(&c, 1, rights, &ps);
        assert!(verify_certificate(&cert, &c, &s.members).is_ok());
        let old = s.clone();
        assert_eq!(
            publish(&mut s, &cert, 5, FEE_OK),
            Err(ModelError::InvalidRights)
        );
        assert_eq!(s, old);
    }
    let canonical = allocation([3000 * CKB; 3]);
    let root = factory_right_sparse_root(&canonical).unwrap();
    assert_eq!(
        validate_backing(&canonical, [0; 32], &s.members, &s.custody),
        Err(ModelError::InvalidRights)
    );
    assert_eq!(
        validate_backing(&canonical, root, &s.members, &s.custody),
        Ok(())
    );

    let overflowing = certificate_for(&c, 1, allocation([u128::MAX, 1, 0]), &ps);
    assert!(verify_certificate(&overflowing, &c, &s.members).is_ok());
    let before = s.clone();
    assert_eq!(
        publish(&mut s, &overflowing, 5, FEE_OK),
        Err(ModelError::ArithmeticOverflow)
    );
    assert_eq!(s, before);
    assert_eq!(
        validate_rights(&allocation([u128::MAX, 1, 0]), &s.members),
        Err(ModelError::ArithmeticOverflow)
    );

    let mut missing = allocation([3000 * CKB; 3]);
    missing.pop();
    let missing_cert = sign_certificate(&c, 1, missing, &ps).unwrap();
    assert!(verify_certificate(&missing_cert, &c, &s.members).is_ok());
    let before = s.clone();
    assert_eq!(
        publish(&mut s, &missing_cert, 5, FEE_OK),
        Err(ModelError::InvalidRights)
    );
    assert_eq!(s, before);
    let canonical = allocation([2000 * CKB, 4000 * CKB, 3000 * CKB]);
    let root = factory_right_sparse_root(&canonical).unwrap();
    let mut unsorted = canonical;
    unsorted.reverse();
    let noncanonical = certificate_with_root(&c, 1, unsorted, root, &ps);
    assert!(verify_certificate_signatures_only(&noncanonical, &c, &s.members).is_ok());
    assert!(verify_certificate(&noncanonical, &c, &s.members).is_ok());
    let before = s.clone();
    assert_eq!(
        publish(&mut s, &noncanonical, 5, FEE_OK),
        Err(ModelError::InvalidRights),
        "a signed sparse root cannot bypass ordered complete rights validation"
    );
    assert_eq!(s, before);
}
