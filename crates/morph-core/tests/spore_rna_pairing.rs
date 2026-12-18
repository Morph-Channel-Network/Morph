use morph_script_common::spore_rna::{
    RNA_POLICY_LEN, RnaArgs, RnaError, RnaPolicy, RnaState, SPORE_MIME_PREFIX, SporeCall,
    SporePairTag,
};

#[test]
fn wallet_wear_and_paired_transfer_keep_separate_counters() {
    let worn = RnaState {
        sequence: 1,
        revision: 1,
        durability: 63,
    };
    let moved = RnaState {
        sequence: 2,
        ..worn
    };
    RnaState::INITIAL.validate_successor(worn, false).unwrap();
    worn.validate_successor(moved, true).unwrap();
    assert_eq!(RnaState::parse(&moved.encode().unwrap()), Ok(moved));
    assert_eq!(
        worn.validate_successor(
            RnaState {
                sequence: 2,
                revision: 2,
                durability: 64,
            },
            false,
        ),
        Err(RnaError::Transition)
    );
    assert_eq!(
        worn.validate_successor(
            RnaState {
                durability: 62,
                ..moved
            },
            true
        ),
        Err(RnaError::Transition)
    );
    assert_eq!(
        moved.validate_successor(RnaState::INITIAL, true),
        Err(RnaError::Transition)
    );
    assert_eq!(
        RnaState {
            sequence: u64::MAX,
            ..moved
        }
        .validate_successor(moved, true),
        Err(RnaError::Transition)
    );
}

#[test]
fn native_pair_tag_has_a_single_policy_and_rule() {
    let policy = RnaPolicy {
        spore_type: [1; 32],
        spore_elf: [2; 32],
        mutant_type: [3; 32],
        mutant_elf: [4; 32],
        rule_id: [0xab; 32],
        rule_elf: [6; 32],
    };
    let encoded = policy.encode().unwrap();
    assert_eq!(encoded.len(), RNA_POLICY_LEN);
    assert_eq!(RnaPolicy::parse(&encoded), Ok(policy));
    let hash = policy.data_hash().unwrap();
    let args = RnaArgs {
        spore_identity: [7; 32],
        policy: hash,
    };
    assert_eq!(RnaArgs::parse(&args.encode()), Ok(args));
    let mut mime = SPORE_MIME_PREFIX.to_vec();
    mime.extend_from_slice("ab".repeat(32).as_bytes());
    let content_offset = 20 + mime.len() as u32;
    let length = content_offset + 36;
    let mut data = [length, 16, content_offset, length, mime.len() as u32]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect::<Vec<_>>();
    data.extend_from_slice(&mime);
    data.extend_from_slice(&32u32.to_le_bytes());
    data.extend_from_slice(&hash);
    assert_eq!(
        SporePairTag::parse(&data),
        Ok(SporePairTag {
            identity: None,
            policy: hash,
            rule_id: policy.rule_id
        })
    );
    let tag = SporePairTag::parse(&data).unwrap();
    assert_eq!(tag.encode().unwrap(), data);
    let mut portable = SporePairTag {
        identity: Some([0x77; 32]),
        ..tag
    };
    let mut extended = portable.encode().unwrap();
    assert_eq!(SporePairTag::parse(&extended), Ok(portable));
    extended.pop();
    assert!(SporePairTag::parse(&extended).is_err());
    portable.identity = Some([0; 32]);
    assert!(portable.encode().is_err());
    data[20 + SPORE_MIME_PREFIX.len()] = b'A';
    assert_eq!(SporePairTag::parse(&data), Err(RnaError::Encoding));
    assert_eq!(SporePairTag::parse(&data[..21]), Err(RnaError::Encoding));
}

#[test]
fn native_abi_rejects_burn_and_checks_canonical_index_shapes() {
    assert_eq!(
        SporeCall::parse(&[b"spore-mutant-v1", b"transfer", b"5", b"0", b"1"]),
        Ok(SporeCall::Transfer {
            rule: 5,
            input: 0,
            output: 1
        })
    );
    for args in [
        [b"spore-mutant-v1".as_slice(), b"burn", b"0", b"0", b"-"],
        [b"spore-mutant-v1".as_slice(), b"mint", b"02", b"-", b"1"],
        [b"spore-mutant-v1".as_slice(), b"mint", b"64", b"-", b"1"],
        [b"spore-mutant-v1".as_slice(), b"transfer", b"2", b"-", b"1"],
    ] {
        assert!(SporeCall::parse(&args).is_err());
    }
}
