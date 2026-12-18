use super::*;
use morph_rna_policies::LayoutPolicy;

pub(super) const MATRIX: &[u8] = &[1, 3, 4, 1, 3, 2, 0, 5, 3, 2, 2];

pub(super) fn published(growth: bool) -> Lab {
    let mut lab = Lab::using::<LayoutPolicy>(
        "morph-rna-layout-policy",
        Verification::Deterministic,
        growth,
    );
    let publish = Event {
        before: &LayoutPolicy::EMPTY,
        after: MATRIX,
        action: &[1],
        evidence: &[],
    };
    let next = lab.head.successor(&lab.args, publish).unwrap();
    let tx = lab.update(next, publish);
    lab.commit(&tx, next);
    lab
}

#[test]
#[ignore = "requires scripts/test-rna.sh"]
fn blueprint_can_be_solved_by_the_new_owner_only_with_a_valid_certificate() {
    let mut lab = published(false);
    lab.transfer();
    let (solution, proof) = LayoutPolicy::solve(MATRIX).unwrap();
    assert_eq!(&solution[34..], &[5, 0, 1, 0, 2]);
    let certify = Event {
        before: MATRIX,
        after: &solution,
        action: &proof,
        evidence: &[],
    };

    let mut wrong = solution.clone();
    wrong[2] ^= 1;
    for bad in [
        Event {
            action: &[2],
            ..certify
        },
        Event {
            action: &[2, 0, 0, 0, 0, 0, 0],
            ..certify
        },
        Event {
            after: &wrong,
            ..certify
        },
        Event {
            action: &[1],
            after: MATRIX,
            ..certify
        },
    ] {
        let next = lab.head.successor(&lab.args, bad).unwrap();
        let tx = lab.update(next, bad);
        assert!(lab.ctx.verify_tx(&tx, LIMIT).is_err());
    }
    let next = lab.head.successor(&lab.args, certify).unwrap();
    let tx = lab.update(next, certify);
    lab.commit(&tx, next);

    // Re-open with a new cost table and exercise the largest allowed proof.
    let mut matrix = vec![1, 31];
    matrix.resize(2 + 31 * 31, 255);
    let (solution2, proof2) = LayoutPolicy::solve(&matrix).unwrap();
    assert_eq!(u16::from_le_bytes([solution2[34], solution2[35]]), 31 * 255);
    for event in [
        Event {
            before: &solution,
            after: &matrix,
            action: &[1],
            evidence: &[],
        },
        Event {
            before: &matrix,
            after: &solution2,
            action: &proof2,
            evidence: &[],
        },
    ] {
        let next = lab.head.successor(&lab.args, event).unwrap();
        let tx = lab.update(next, event);
        lab.commit(&tx, next);
    }
    assert_eq!(lab.head.revision, 4);
}
