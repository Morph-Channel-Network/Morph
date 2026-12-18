use morph_script_common::spore_custody::{GameCheckpoint, MAX_WEAR_ACTIONS, WearOrigin, WearTrace};
use morph_script_common::spore_rna::RnaError;

const ORIGIN: WearOrigin = WearOrigin {
    funding_context: [9; 32],
    opening_checkpoint: [8; 32],
};

fn checkpoint(revision: u64, durability: u16) -> GameCheckpoint {
    GameCheckpoint {
        revision,
        durability,
    }
}

#[test]
fn wear_and_allocation_only_states_extend_the_same_trace() {
    let original = WearTrace::parse(&[1, 0, 0, 0]).unwrap();
    let initial = original.head(&ORIGIN).unwrap();
    let first = WearTrace::parse(&[1, 1, 0, 0, 0, 17, 0]).unwrap();
    let latest = WearTrace::parse(&[1, 2, 0, 0, 0, 17, 0, 1, 3, 0]).unwrap();
    let opening = checkpoint(0, 80);
    let first_head = first
        .verify_candidate(&ORIGIN, opening, initial, checkpoint(1, 63))
        .unwrap();
    assert_eq!(
        first.verify_candidate(&ORIGIN, opening, first_head, checkpoint(1, 63)),
        Ok(first_head)
    );
    assert_eq!(
        latest.verify_candidate(&ORIGIN, opening, first_head, checkpoint(2, 60)),
        latest.verify_candidate(&ORIGIN, opening, initial, checkpoint(2, 60))
    );
    assert_eq!(
        latest.verify_candidate(&ORIGIN, opening, first_head, checkpoint(1, 60)),
        Err(RnaError::Transition)
    );
}

#[test]
fn a_divergent_trace_cannot_replace_a_valid_prefix() {
    let before = WearTrace::parse(&[1, 1, 0, 0, 0, 17, 0]).unwrap();
    let altered = WearTrace::parse(&[1, 2, 0, 0, 0, 16, 0, 1, 4, 0]).unwrap();
    let previous = before.head(&ORIGIN).unwrap();
    assert_eq!(
        altered.verify_candidate(&ORIGIN, checkpoint(0, 80), previous, checkpoint(2, 60)),
        Err(RnaError::Transition)
    );
    let other_context = WearOrigin {
        funding_context: [7; 32],
        ..ORIGIN
    };
    assert_eq!(
        before.verify_candidate(
            &other_context,
            checkpoint(0, 80),
            previous,
            checkpoint(1, 63)
        ),
        Err(RnaError::Transition)
    );
}

#[test]
fn rejects_malformed_trace_and_wear_exceeding_remaining_durability() {
    assert!(WearTrace::parse(&[1, 1, 0, 0, 2, 1, 0]).is_err());
    assert!(WearTrace::parse(&[1, 1, 0, 0, 0, 0, 0]).is_err());
    assert!(WearTrace::parse(&[1, 1, 0, 0, 0, 1, 0, 0]).is_err());
    let mut over_limit = [0; 4 + (MAX_WEAR_ACTIONS + 1) * 3];
    over_limit[0] = 1;
    over_limit[1] = (MAX_WEAR_ACTIONS + 1) as u8;
    assert!(WearTrace::parse(&over_limit).is_err());

    let initial = WearTrace::parse(&[1, 0, 0, 0])
        .unwrap()
        .head(&ORIGIN)
        .unwrap();
    let wear = WearTrace::parse(&[1, 1, 0, 0, 0, 21, 0]).unwrap();
    assert_eq!(
        wear.verify_candidate(&ORIGIN, checkpoint(3, 20), initial, checkpoint(4, 0)),
        Err(RnaError::Transition)
    );
}

#[test]
fn paired_manifest_and_candidate_keep_one_indivisible_beneficiary() {
    use morph_script_common::spore_custody::{SporeCandidate, SporeCustodyPair};

    let pair = SporeCustodyPair {
        spore_type: [1; 32],
        spore_data: [2; 32],
        rna_type: [3; 32],
        opening_checkpoint: ORIGIN.opening_checkpoint,
        policy: [4; 32],
        vault_lock: [5; 32],
        spore_capacity: 31_800_000_000,
        rna_capacity: 25_300_000_000,
    };
    let raw = pair.encode().unwrap();
    assert_eq!(SporeCustodyPair::parse(&raw), Ok(pair));
    assert_eq!(
        SporeCustodyPair {
            rna_type: pair.spore_type,
            ..pair
        }
        .encode(),
        Err(RnaError::Pair)
    );

    let mut original = [0; 23];
    original[0] = 1;
    original[4] = 1;
    original[12] = 63;
    original[16..].copy_from_slice(&[1, 1, 0, 0, 0, 17, 0]);
    let previous = SporeCandidate::parse(&original).unwrap();
    let mut moved = original;
    moved[1] = 1;
    let selected = SporeCandidate::parse(&moved).unwrap();
    assert_ne!(selected.beneficiary, previous.beneficiary);
    assert_eq!(
        selected.verify(
            &pair,
            ORIGIN.funding_context,
            checkpoint(0, 80),
            Some(&previous)
        ),
        previous.verify(&pair, ORIGIN.funding_context, checkpoint(0, 80), None),
    );
    moved[1] = 2;
    assert!(SporeCandidate::parse(&moved).is_err());
}

#[test]
fn one_exit_can_apply_multiple_actions_to_the_frozen_checkpoint() {
    use morph_script_common::blake2b256;
    use morph_script_common::spore_custody::{
        SporeCandidate, SporeCheckpoint, SporeCustodyPair, SporeSettlementContext,
    };

    let context = SporeSettlementContext {
        funding_context: ORIGIN.funding_context,
        state_type: [7; 32],
        state_outpoint: [8; 36],
        descriptor_commitment: [9; 32],
    };
    let opening = SporeCheckpoint::INITIAL
        .enter_channel(context.state_type)
        .unwrap();
    assert_eq!(opening.sequence, 1);
    assert!(opening.enter_channel([8; 32]).is_err());
    let pair = SporeCustodyPair {
        spore_type: [1; 32],
        spore_data: [2; 32],
        rna_type: [3; 32],
        opening_checkpoint: blake2b256(&[&opening.encode().unwrap()]),
        policy: [4; 32],
        vault_lock: [5; 32],
        spore_capacity: 31_800_000_000,
        rna_capacity: 25_300_000_000,
    };
    let mut descriptor = [0; 29];
    descriptor[0] = 1;
    descriptor[1] = 1;
    descriptor[4] = 3;
    descriptor[12] = 59;
    descriptor[16..].copy_from_slice(&[1, 3, 0, 0, 0, 17, 0, 1, 3, 0, 0, 1, 0]);
    let candidate = SporeCandidate::parse(&descriptor).unwrap();
    let successor = candidate.settle(&pair, opening, &context).unwrap();
    assert_eq!(successor.sequence, 2);
    assert_eq!(successor.game, checkpoint(3, 59));
    assert_eq!(successor.custody_epoch, 2);
    assert!(successor.channel_state_type.is_none());
    assert_ne!(successor.last_settlement, [0; 32]);
    assert_eq!(
        SporeCheckpoint::parse(&successor.encode().unwrap()),
        Ok(successor)
    );
    assert_eq!(
        candidate.settle(&pair, SporeCheckpoint::INITIAL, &context),
        Err(RnaError::Pair)
    );
    assert_eq!(
        candidate.settle(
            &pair,
            opening,
            &SporeSettlementContext {
                state_type: [6; 32],
                ..context
            }
        ),
        Err(RnaError::Pair)
    );
}

#[test]
fn paired_custody_reserves_cover_both_wallet_exits_and_the_vault() {
    use ckb_types::{packed::Script, prelude::*};
    use morph_script_common::multi_asset::encode_multi_asset_vault_args;
    use morph_script_common::spore_custody::SporeCustodyPair;
    use morph_script_common::spore_rna::{RnaArgs, SECP256K1_BLAKE160};
    use morph_script_common::{blake2b256, relative_block_since};

    fn script(code: [u8; 32], mode: u8, args: &[u8]) -> Script {
        Script::new_builder()
            .code_hash(code.pack())
            .hash_type(mode)
            .args(args.pack())
            .build()
    }

    let wallet_a = script(SECP256K1_BLAKE160, 1, &[1; 20]);
    let wallet_b = script(SECP256K1_BLAKE160, 1, &[2; 20]);
    let vault_args = encode_multi_asset_vault_args(
        &[1; 32],
        relative_block_since(5).unwrap(),
        &[2; 32],
        &[3; 32],
    )
    .unwrap();
    let vault = script([7; 32], 2, &vault_args);
    let native = script([8; 32], 1, &[9; 32]);
    let native_hash = blake2b256(&[native.as_slice()]);
    let tag = morph_script_common::spore_rna::SporePairTag {
        identity: None,
        policy: [10; 32],
        rule_id: [12; 32],
    };
    let data = tag.encode().unwrap();
    let rna_args = RnaArgs {
        spore_identity: native_hash,
        policy: [10; 32],
    }
    .encode();
    let rna = script([11; 32], 2, &rna_args);
    let pair = SporeCustodyPair {
        spore_type: native_hash,
        spore_data: blake2b256(&[&data]),
        rna_type: blake2b256(&[rna.as_slice()]),
        opening_checkpoint: ORIGIN.opening_checkpoint,
        policy: [10; 32],
        vault_lock: blake2b256(&[vault.as_slice()]),
        spore_capacity: 375 * 100_000_000,
        rna_capacity: 350 * 100_000_000,
    };
    let verify = |pair: SporeCustodyPair, recipient: &Script| {
        pair.verify_geometry(
            vault.as_slice(),
            native.as_slice(),
            &data,
            rna.as_slice(),
            [wallet_a.as_slice(), recipient.as_slice()],
        )
    };
    verify(pair, &wallet_b).unwrap();
    let extended = morph_script_common::spore_rna::SporePairTag {
        identity: Some([13; 32]),
        ..tag
    }
    .encode()
    .unwrap();
    let mut portable = SporeCustodyPair {
        spore_data: blake2b256(&[&extended]),
        ..pair
    };
    let check = |p: SporeCustodyPair| {
        p.verify_geometry(
            vault.as_slice(),
            native.as_slice(),
            &extended,
            rna.as_slice(),
            [wallet_a.as_slice(), wallet_b.as_slice()],
        )
    };
    assert!(check(pair).is_err());
    assert!(check(portable).is_err());
    portable.spore_capacity += 32 * 100_000_000;
    check(portable).unwrap();
    assert_eq!(
        verify(
            SporeCustodyPair {
                spore_capacity: 279 * 100_000_000,
                ..pair
            },
            &wallet_b
        ),
        Err(RnaError::Pair)
    );
    assert_eq!(
        verify(
            SporeCustodyPair {
                rna_capacity: 349 * 100_000_000,
                ..pair
            },
            &wallet_b
        ),
        Err(RnaError::Pair)
    );
    assert_eq!(
        verify(
            SporeCustodyPair {
                policy: [12; 32],
                ..pair
            },
            &wallet_b
        ),
        Err(RnaError::Pair)
    );
    assert_eq!(
        verify(pair, &script([6; 32], 1, &[2; 20])),
        Err(RnaError::Owner)
    );
}

#[test]
fn settlement_transfers_both_cells_at_their_committed_capacity() {
    use morph_script_common::blake2b256;
    use morph_script_common::spore_custody::{
        ResolvedPairCell, SporeCandidate, SporeCheckpoint, SporeCustodyPair, SporeSettlementContext,
    };
    use morph_script_common::spore_rna::SPORE_MIME_PREFIX;

    let mut mime = SPORE_MIME_PREFIX.to_vec();
    mime.extend_from_slice(&[b'a'; 64]);
    let content = 20 + mime.len() as u32;
    let end = content + 36;
    let mut native_data = [end, 16, content, end, mime.len() as u32]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect::<Vec<_>>();
    native_data.extend_from_slice(&mime);
    native_data.extend_from_slice(&32u32.to_le_bytes());
    native_data.extend_from_slice(&[4; 32]);

    let context = SporeSettlementContext {
        funding_context: [6; 32],
        state_type: [7; 32],
        state_outpoint: [8; 36],
        descriptor_commitment: [9; 32],
    };
    let genesis = SporeCheckpoint::INITIAL.encode().unwrap();
    let opening = SporeCheckpoint::INITIAL
        .enter_channel(context.state_type)
        .unwrap();
    let frozen = opening.encode().unwrap();
    let pair = SporeCustodyPair {
        spore_type: [1; 32],
        spore_data: blake2b256(&[&native_data]),
        rna_type: [3; 32],
        opening_checkpoint: blake2b256(&[&frozen]),
        policy: [4; 32],
        vault_lock: [5; 32],
        spore_capacity: 375 * 100_000_000,
        rna_capacity: 350 * 100_000_000,
    };
    let wallet = [[11; 32], [12; 32]];
    fn cells<'a>(
        pair: &SporeCustodyPair,
        lock: [u8; 32],
        native: &'a [u8],
        rna: &'a [u8],
    ) -> [ResolvedPairCell<'a>; 2] {
        [
            ResolvedPairCell {
                type_hash: pair.spore_type,
                lock_hash: lock,
                capacity: pair.spore_capacity,
                data: native,
            },
            ResolvedPairCell {
                type_hash: pair.rna_type,
                lock_hash: lock,
                capacity: pair.rna_capacity,
                data: rna,
            },
        ]
    }
    let wallet_inputs = cells(&pair, wallet[0], &native_data, &genesis);
    let custody = cells(&pair, pair.vault_lock, &native_data, &frozen);
    assert_eq!(
        pair.verify_admission(&wallet_inputs, &custody, &wallet[0], context.state_type),
        Ok(opening)
    );

    let candidate = SporeCandidate::parse(&[
        1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 63, 0, 0, 0, 1, 1, 0, 0, 0, 17, 0,
    ])
    .unwrap();
    let result = candidate
        .settle(&pair, opening, &context)
        .unwrap()
        .encode()
        .unwrap();
    let mut payouts = cells(&pair, wallet[1], &native_data, &result);
    candidate
        .verify_exit(&pair, &custody, &payouts, &wallet, &context)
        .unwrap();
    payouts[1].lock_hash = wallet[0];
    assert_eq!(
        candidate.verify_exit(&pair, &custody, &payouts, &wallet, &context),
        Err(RnaError::Pair)
    );
    payouts[1].lock_hash = wallet[1];
    payouts[1].capacity -= 1;
    assert_eq!(
        candidate.verify_exit(&pair, &custody, &payouts, &wallet, &context),
        Err(RnaError::Pair)
    );
}

#[test]
fn construct_from_opening_and_complete_history() {
    use morph_script_common::spore_custody::SporeCandidate;
    let base = checkpoint(2, 74);
    let actions = [(0, 9), (1, 3)];
    let raw = SporeCandidate::build(base, 1, &actions).unwrap();
    let next = SporeCandidate::parse(&raw).unwrap();
    assert_eq!(next.beneficiary, 1);
    assert_eq!(next.selected, checkpoint(4, 62));
    assert_eq!(next.wear_actions().collect::<Vec<_>>(), actions);
    for invalid in [
        &[(0, 0)][..],
        &[(2, 1)],
        &[(1, 75)],
        &[(1, 1); MAX_WEAR_ACTIONS + 1],
    ] {
        assert!(SporeCandidate::build(base, 0, invalid).is_err());
    }
    assert!(SporeCandidate::build(base, 2, &actions).is_err());
}
