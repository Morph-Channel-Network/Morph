use k256::ecdsa::{Signature, SigningKey, signature::hazmat::PrehashSigner};
use morph_script_common::{
    blake2b256 as hash,
    spore_channel::{CONFIG, Channel, MAGIC},
    spore_custody::{SporeCandidate, SporeCheckpoint, SporeCustodyPair},
};

fn keys() -> [SigningKey; 2] {
    [1u8, 2].map(|i| SigningKey::from_slice(&[i; 32]).unwrap())
}

fn opening() -> Vec<u8> {
    let mut bytes = MAGIC.to_vec();
    bytes.extend([9; 32]);
    bytes.extend([8; 32]);
    for k in keys() {
        bytes.extend_from_slice(k.verifying_key().to_sec1_point(true).as_bytes());
    }
    let frozen = SporeCheckpoint::INITIAL
        .enter_channel([8; 32])
        .unwrap()
        .encode()
        .unwrap();
    let pair = SporeCustodyPair {
        spore_type: [1; 32],
        rna_type: [2; 32],
        spore_data: [3; 32],
        opening_checkpoint: hash(&[&frozen]),
        policy: [4; 32],
        vault_lock: [5; 32],
        spore_capacity: 407 * 100_000_000,
        rna_capacity: 350 * 100_000_000,
    };
    bytes.extend(pair.encode().unwrap());
    bytes.extend(frozen);
    assert_eq!(bytes.len(), CONFIG);
    bytes
}

fn candidate(number: u64, work: &[(u8, u16)]) -> Vec<u8> {
    let mut raw = number.to_le_bytes().to_vec();
    raw.extend([1; 32]);
    raw.extend(SporeCandidate::build(SporeCheckpoint::INITIAL.game, 1, work).unwrap());
    raw
}
fn sign(digest: [u8; 32]) -> Vec<u8> {
    let mut bytes = vec![];
    for key in keys() {
        let sig: Signature = key.sign_prehash(&digest).unwrap();
        bytes.extend(sig.to_bytes());
    }
    bytes
}

#[test]
fn distinct_domains_and_two_participants_for_each_disposition() {
    let config = opening();
    let c = Channel::parse(&config).unwrap();
    let body = candidate(2, &[(0, 6)]);
    let point = [7; 36];
    let publish = sign(c.digest(&body, None));
    let close = sign(c.digest(&body, Some(&point)));
    c.authorise(&body, None, &publish).unwrap();
    c.authorise(&body, Some(&point), &close).unwrap();
    assert!(c.authorise(&body, None, &close).is_err());
    assert!(c.authorise(&body, Some(&point), &publish).is_err());
    assert!(c.authorise(&body, Some(&[6; 36]), &close).is_err());
    assert!(c.authorise(&body, None, &publish[..64]).is_err());
    let mut changed = config;
    changed[8] ^= 1;
    assert!(
        Channel::parse(&changed)
            .unwrap()
            .authorise(&body, None, &publish)
            .is_err()
    );
    changed.copy_within(72..105, 105);
    assert!(Channel::parse(&changed).is_err());
}

#[test]
fn dispute_requires_a_strict_successor_with_the_complete_work_prefix() {
    let config = opening();
    let c = Channel::parse(&config).unwrap();
    let first = candidate(1, &[]);
    let second = candidate(2, &[(0, 6)]);
    let third = candidate(3, &[(0, 6), (1, 4)]);
    c.candidate(&first, &[]).unwrap();
    c.candidate(&second, &first).unwrap();
    c.candidate(&third, &second).unwrap();
    assert!(c.candidate(&second, &third).is_err());
    assert!(c.candidate(&second, &second).is_err());
    assert!(
        c.candidate(&candidate(4, &[(0, 3), (1, 7)]), &third)
            .is_err()
    );
    assert!(c.candidate(&candidate(4, &[(0, 6)]), &third).is_err());
    for n in 0..third.len() {
        assert!(c.candidate(&third[..n], &second).is_err());
    }
}

#[test]
fn exact_frozen_pair_and_state_identity() {
    let mut r = opening();
    for n in 0..r.len() {
        assert!(Channel::parse(&r[..n]).is_err());
    }
    for i in [0, 40, 242, 354, 380, 390] {
        r[i] ^= 1;
        assert!(Channel::parse(&r).is_err());
        r[i] ^= 1;
    }
    r.push(0);
    assert!(Channel::parse(&r).is_err());
}
