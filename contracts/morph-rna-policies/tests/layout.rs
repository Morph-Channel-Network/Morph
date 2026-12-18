use morph_rna_policies::LayoutPolicy;
use morph_script_common::rna::{Checkpoint, Event, Policy, RnaArgs, state_root};

fn valid(before: &[u8], after: &[u8], action: &[u8]) -> bool {
    let args = RnaArgs {
        spore_identity: [1; 32],
        policy: [2; 32],
    };
    let prev = Checkpoint::genesis(&args, state_root(before));
    let step = Event {
        before,
        after,
        action,
        evidence: &[],
    };
    prev.successor(&args, step).is_ok() && LayoutPolicy::validate(&args, prev, step).is_ok()
}

#[test]
fn optimal_cost_agrees_with_enumeration_for_every_small_binary_matrix() {
    let permutations = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    for bits in 0..512 {
        let mut matrix = vec![1, 3];
        matrix.extend((0..9).map(|i| if bits & (1 << i) != 0 { 255 } else { 0 }));
        let cost = |p: &[usize; 3]| {
            (0..3)
                .map(|i| u16::from(matrix[2 + 3 * i + p[i]]))
                .sum::<u16>()
        };
        let optimum = permutations.iter().map(cost).min().unwrap();
        let (solution, proof) = LayoutPolicy::solve(&matrix).unwrap();
        assert_eq!(solution[34..36], optimum.to_le_bytes());
        assert!(valid(&matrix, &solution, &proof));
        for permutation in &permutations {
            let mut candidate = solution.clone();
            candidate[34..36].copy_from_slice(&cost(permutation).to_le_bytes());
            candidate[36..].copy_from_slice(&permutation.map(|j| j as u8));
            assert_eq!(
                valid(&matrix, &candidate, &proof),
                cost(permutation) == optimum
            );
        }
    }
}

#[test]
fn certificate_checks_every_edge_and_cannot_replace_the_published_problem() {
    let matrix = [1, 3, 4, 1, 3, 2, 0, 5, 3, 2, 2];
    let (solution, proof) = LayoutPolicy::solve(&matrix).unwrap();
    assert!(valid(&[0], &matrix, &[1]));
    assert!(valid(&matrix, &solution, &[2, 0, 0, 254, 255, 0, 0]));
    assert!(!valid(&solution, &matrix, &[1]));
    assert!(!valid(&matrix, &matrix, &[1]));
    assert!(!valid(&matrix, &solution, &[2, 0, 0, 0, 128, 255, 127]));
    for bad in [
        &[][..],
        &[1, 1, 5],
        &[1, 2, 5],
        &[1, 32],
        &[1, 2, 0, 0, 0, 0, 0],
    ] {
        assert!(LayoutPolicy::solve(bad).is_err());
        assert!(!valid(&[0], bad, &[1]));
    }
    for i in 0..solution.len() {
        assert!(!valid(&matrix, &solution[..i], &proof));
    }
    for i in 0..proof.len() {
        assert!(!valid(&matrix, &solution, &proof[..i]));
    }
    let mut padded = proof.clone();
    padded.push(0);
    assert!(!valid(&matrix, &solution, &padded));
    for (i, b) in [(0, 1), (1, 2), (34, 1), (36, 0), (36, 255)] {
        let mut wrong = solution.clone();
        wrong[i] = b;
        assert!(!valid(&matrix, &wrong, &proof));
    }
    let mut changed = matrix;
    changed[2] = 5;
    assert!(!valid(&changed, &solution, &proof));
    assert!(valid(&solution, &changed, &[1]));
}
