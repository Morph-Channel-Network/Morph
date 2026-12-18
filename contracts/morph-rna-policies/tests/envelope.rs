use morph_rna_policies::{Meter, MeterPolicy};
use morph_script_common::{rna::*, spore_rna::RnaPolicy};

#[test]
fn a_meter_history_can_exceed_the_wear_budget_and_be_replayed() {
    let args = RnaArgs {
        spore_identity: [1; 32],
        policy: [2; 32],
    };
    let start = Checkpoint::genesis(&args, MeterPolicy::initial(&args));
    let mut head = start;
    let mut meter = Meter::NEW;
    let mut log = Vec::new();
    for _ in 0..100 {
        for action in [&[1, 232, 3][..], &[2]] {
            let after = meter.apply(action).unwrap();
            let e = Event {
                before: &meter.encode(),
                after: &after.encode(),
                action,
                evidence: &[],
            };
            log.push(e.encode().unwrap());
            head = head.successor(&args, e).unwrap();
            meter = after;
        }
    }
    assert_eq!(
        (head.revision, meter.hours, meter.services),
        (200, 100_000, 100)
    );
    let mut restored = start;
    for raw in log {
        let event = Event::parse(&raw).unwrap();
        MeterPolicy::validate(&args, restored, event).unwrap();
        restored = restored.successor(&args, event).unwrap();
    }
    assert_eq!(restored, head);
    assert_ne!(restored.history_root, start.history_root);
    assert_eq!(Checkpoint::parse(&head.encode()).unwrap(), restored);
    assert!(meter.apply(&[2]).is_err());
    assert!(meter.apply(&[1, 233, 3]).is_err());
    assert!(
        Meter {
            hours: u64::MAX,
            ..meter
        }
        .apply(&[1, 1, 0])
        .is_err()
    );
}

#[test]
fn envelopes_are_exact_and_scoped_to_identity_and_policy() {
    let manifest = Manifest {
        native: RnaPolicy {
            spore_type: [1; 32],
            spore_elf: [2; 32],
            mutant_type: [3; 32],
            mutant_elf: [4; 32],
            rule_id: [5; 32],
            rule_elf: [6; 32],
        },
        program: [7; 32],
        verification: Verification::Deterministic,
    };
    let bytes = manifest.encode().unwrap();
    assert_eq!(Manifest::parse(&bytes), Ok(manifest));
    for offset in [0, 208, 241] {
        let mut bad = bytes;
        bad[offset] = 2;
        assert!(Manifest::parse(&bad).is_err());
    }
    let args = RnaArgs {
        spore_identity: [8; 32],
        policy: manifest.id().unwrap(),
    };
    let head = Checkpoint::genesis(&args, state_root(&[1]));
    let event = Event {
        before: &[1],
        after: &[2],
        action: &[3],
        evidence: &[],
    };
    let mut raw = event.encode().unwrap();
    for end in 0..raw.len() {
        assert!(Event::parse(&raw[..end]).is_err());
    }
    raw.push(0);
    assert!(Event::parse(&raw).is_err());
    assert!(
        Event {
            evidence: &[1; MAX_FIELD + 1],
            ..event
        }
        .encode()
        .is_err()
    );
    assert!(
        Checkpoint {
            revision: u64::MAX,
            ..head
        }
        .successor(&args, event)
        .is_err()
    );
    let next = head.successor(&args, event).unwrap();
    assert!(
        head.successor(
            &args,
            Event {
                before: &[2],
                ..event
            }
        )
        .is_err()
    );
    for other in [
        RnaArgs {
            spore_identity: [9; 32],
            ..args
        },
        RnaArgs {
            policy: [9; 32],
            ..args
        },
    ] {
        assert_ne!(head.successor(&other, event).unwrap(), next);
    }
    assert_ne!(
        head.successor(
            &args,
            Event {
                action: &[4],
                ..event
            }
        )
        .unwrap(),
        next
    );
}
