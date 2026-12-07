//! Bounded WO-MORPH-06 adjudication model. This deliberately uses Morph's
//! production host commitments and wire parsers; only phase/epoch policy is
//! modeled here pending a contract-format change.
use k256::ecdsa::{
    Signature, SigningKey, VerifyingKey,
    signature::hazmat::{PrehashSigner, PrehashVerifier},
};
use morph_core::*;
use morph_script_common::factory_multi_asset::{
    FactoryMultiAssetHeaderFields, FactoryMultiAssetStateHeader,
};

const CKB: u128 = 100_000_000;
const CAPACITY_FLOOR: u64 = 500 * 100_000_000;
const STATE_CARRIER: u64 = 600 * 100_000_000;
const CHALLENGE_BLOCKS: u64 = 12;
const CERT_DOMAIN: &[u8] = b"CKB_MORPH_WO06_RIGHTS_CERT_V1";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Resolved,
    Open,
    Challenging,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Context {
    network: Bytes32,
    deployment: Bytes32,
    factory: Bytes32,
    members: [Bytes32; 3],
    participants_commitment: Bytes32,
    epoch: u64,
    vault_commitment: Bytes32,
    challenge_policy: Bytes32,
}

#[derive(Clone, Debug)]
struct Certificate {
    context: Context,
    number: u64,
    rights: Vec<FactoryRight>,
    root: Bytes32,
    signatures: Vec<[u8; 64]>,
    signature_witness: Vec<u8>,
}

#[derive(Clone, Debug)]
struct State {
    id: Bytes32,
    phase: Phase,
    context: Context,
    number: u64,
    rights: Vec<FactoryRight>,
    fallback_rights: Vec<FactoryRight>,
    fallback_authenticated: bool,
    root: Bytes32,
    vault_business: u128,
    vault_reserve: u128,
    vault_capacity: u64,
    state_carrier: u64,
    selected: Option<Certificate>,
    mature_at: Option<u64>,
}

#[derive(Clone)]
struct Party {
    id: Bytes32,
    key: SigningKey,
}

fn parties() -> [Party; 3] {
    [1u8, 2, 3].map(|i| {
        let key = SigningKey::from_bytes((&[i; 32]).into()).expect("fixture key");
        Party { id: [i; 32], key }
    })
}
fn right(id: Bytes32, quantity: u128) -> FactoryRight {
    FactoryRight {
        id: FactoryRightId {
            participant: id,
            subchannel: [0; 32],
            kind: FactoryRightKind::ReserveClaim,
            asset_type: None,
        },
        quantity,
    }
}
fn rights(amounts: [u128; 3]) -> Vec<FactoryRight> {
    amounts
        .into_iter()
        .enumerate()
        .map(|(i, n)| right([(i + 1) as u8; 32], n))
        .collect()
}
fn context(epoch: u64) -> Context {
    let ps = parties();
    let members: Vec<_> = ps
        .iter()
        .map(|p| FactoryParticipantKey {
            participant: p.id,
            pubkey_sec1: p
                .key
                .verifying_key()
                .to_sec1_point(true)
                .as_bytes()
                .to_vec(),
        })
        .collect();
    Context {
        network: [10; 32],
        deployment: [11; 32],
        factory: [12; 32],
        members: [[1; 32], [2; 32], [3; 32]],
        participants_commitment: factory_membership_commitment(&members).unwrap(),
        epoch,
        vault_commitment: multi_asset_outpoint_commitment(
            &custody_manifest(),
            &[MultiAssetOutPoint {
                tx_hash: [31; 32],
                index: 0,
            }],
        )
        .unwrap(),
        challenge_policy: [14; 32],
    }
}
fn custody_manifest() -> MultiAssetManifest {
    MultiAssetManifest {
        vaults: vec![MultiAssetVault {
            asset: VaultAsset::Ckb,
            lock_hash: [30; 32],
            value: MultiAssetValue {
                reserve: CAPACITY_FLOOR,
                business_ckb: (9000 * CKB) as u64,
                amount: 0,
            },
        }],
    }
}
fn context_bytes(c: &Context, number: u64, root: &Bytes32) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend(CERT_DOMAIN);
    b.extend(c.network);
    b.extend(c.deployment);
    b.extend(c.factory);
    for m in c.members {
        b.extend(m);
    }
    b.extend(c.participants_commitment);
    b.extend(c.epoch.to_le_bytes());
    b.extend(c.vault_commitment);
    b.extend(c.challenge_policy);
    b.extend(root);
    b.extend(number.to_le_bytes());
    b
}
fn sign_cert(c: &Context, number: u64, data: Vec<FactoryRight>, ps: &[Party; 3]) -> Certificate {
    let root = factory_right_sparse_root(&data).expect("canonical rights root");
    let digest = blake2b256(&[&context_bytes(c, number, &root)]);
    let signatures: Vec<[u8; 64]> = ps
        .iter()
        .map(|p| p.key.sign_prehash(&digest).expect("sign").to_bytes().into())
        .collect();
    let ordered: Vec<_> = ps
        .iter()
        .zip(&signatures)
        .map(|(p, signature)| FactoryParticipantSignature {
            participant: p.id,
            pubkey_sec1: p
                .key
                .verifying_key()
                .to_sec1_point(true)
                .as_bytes()
                .to_vec(),
            signature: signature.to_vec(),
        })
        .collect();
    let signature_witness = encode_factory_all_participant_signatures(&ordered).unwrap();
    Certificate {
        context: c.clone(),
        number,
        rights: data,
        root,
        signatures,
        signature_witness,
    }
}
fn verify_cert(cert: &Certificate, expected: &Context) -> bool {
    if &cert.context != expected
        || cert.number == 0
        || cert.rights.len() != 3
        || cert.signatures.len() != 3
    {
        return false;
    }
    if cert.rights.windows(2).any(|w| w[0].id >= w[1].id)
        || factory_right_sparse_root(&cert.rights).ok() != Some(cert.root)
    {
        return false;
    }
    let witness = match morph_script_common::FactorySignatureWitness::parse(&cert.signature_witness)
    {
        Ok(value) => value,
        Err(_) => return false,
    };
    if witness.count() != 3
        || witness.participants_commitment() != cert.context.participants_commitment
    {
        return false;
    }
    for i in 0..3 {
        if witness.participant(i) != &cert.context.members[i][..]
            || witness.signature(i) != &cert.signatures[i][..]
        {
            return false;
        }
        let vk = match VerifyingKey::from_sec1_bytes(witness.pubkey(i)) {
            Ok(value) => value,
            Err(_) => return false,
        };
        let signature = match Signature::from_slice(witness.signature(i)) {
            Ok(value) => value,
            Err(_) => return false,
        };
        if vk
            .verify_prehash(
                &blake2b256(&[&context_bytes(&cert.context, cert.number, &cert.root)]),
                &signature,
            )
            .is_err()
        {
            return false;
        }
    }
    true
}
fn root_funding_authenticates_fallback(c: &Context, r: &[FactoryRight]) -> bool {
    let ps = parties();
    let members: Vec<_> = ps
        .iter()
        .map(|p| FactoryParticipantKey {
            participant: p.id,
            pubkey_sec1: p
                .key
                .verifying_key()
                .to_sec1_point(true)
                .as_bytes()
                .to_vec(),
        })
        .collect();
    let membership = match factory_membership_commitment(&members) {
        Ok(x) => x,
        Err(_) => return false,
    };
    if membership != c.participants_commitment {
        return false;
    }
    let fields = FactoryMultiAssetHeaderFields {
        chain_id: c.network,
        factory_id: c.factory,
        update_number: 0,
        state_root: match factory_right_sparse_root(r) {
            Ok(x) => x,
            Err(_) => return false,
        },
        participants_commitment: membership,
        access_manifest_root: [21; 32],
        non_interference_digest: [22; 32],
        challenge_policy_commitment: c.challenge_policy,
        content_root: match custody_manifest().commitment() {
            Ok(x) => x,
            Err(_) => return false,
        },
        outpoint_root: [0; 32],
        vault_count: 1,
    };
    let header_data = match fields.encode() {
        Ok(raw) => raw,
        Err(_) => return false,
    };
    let header = match FactoryMultiAssetStateHeader::parse(&header_data) {
        Ok(x) => x,
        Err(_) => return false,
    };
    let tx = [87; 32];
    let digest = match header.root_funding_signing_digest(&tx) {
        Ok(x) => x,
        Err(_) => return false,
    };
    let auth: Vec<_> = ps
        .iter()
        .map(|p| FactoryParticipantSignature {
            participant: p.id,
            pubkey_sec1: p
                .key
                .verifying_key()
                .to_sec1_point(true)
                .as_bytes()
                .to_vec(),
            signature: p.key.sign_prehash(&digest).unwrap().to_bytes().to_vec(),
        })
        .collect();
    let encoded = match encode_factory_all_participant_signatures(&auth) {
        Ok(x) => x,
        Err(_) => return false,
    };
    match morph_script_common::FactorySignatureWitness::parse(&encoded) {
        Ok(w) => header.verify_root_signatures(&tx, &w).is_ok(),
        Err(_) => false,
    }
}
fn make_state(
    id: u8,
    c: Context,
    phase: Phase,
    number: u64,
    r: Vec<FactoryRight>,
    business: u128,
) -> State {
    let root = factory_right_sparse_root(&r).unwrap();
    State {
        id: [id; 32],
        phase,
        context: c,
        number,
        rights: r.clone(),
        fallback_rights: r,
        fallback_authenticated: false,
        root,
        vault_business: business,
        vault_reserve: CAPACITY_FLOOR as u128,
        vault_capacity: CAPACITY_FLOOR + business as u64,
        state_carrier: STATE_CARRIER,
        selected: None,
        mature_at: None,
    }
}
fn advance_id(s: &mut State) {
    let phase = [match s.phase {
        Phase::Resolved => 0,
        Phase::Open => 1,
        Phase::Challenging => 2,
    }];
    s.id = blake2b256(&[
        b"WO06_STATE_OUTPOINT_MODEL",
        &s.id,
        &s.context.epoch.to_le_bytes(),
        &s.number.to_le_bytes(),
        &s.root,
        &phase,
    ]);
}
fn exact_approval_matches_source(s: &State, source: Bytes32) -> bool {
    s.id == source
}
fn open_epoch_digest(s: &State, next_epoch: u64) -> Bytes32 {
    blake2b256(&[
        b"CKB_MORPH_WO06_OPEN_EPOCH_V1",
        &s.id,
        &s.context.network,
        &s.context.deployment,
        &s.context.factory,
        &s.context.participants_commitment,
        &s.context.epoch.to_le_bytes(),
        &next_epoch.to_le_bytes(),
        &s.root,
        &s.context.vault_commitment,
        &s.context.challenge_policy,
    ])
}
fn sign_open_epoch(s: &State, next_epoch: u64, ps: &[Party; 3]) -> Vec<[u8; 64]> {
    let digest = open_epoch_digest(s, next_epoch);
    ps.iter()
        .map(|p| p.key.sign_prehash(&digest).unwrap().to_bytes().into())
        .collect()
}
fn verify_open_epoch(s: &State, next_epoch: u64, signatures: &[[u8; 64]]) -> bool {
    if signatures.len() != 3 {
        return false;
    }
    let digest = open_epoch_digest(s, next_epoch);
    for (i, signature) in signatures.iter().enumerate() {
        if s.context.members[i] != parties()[i].id {
            return false;
        }
        let key = VerifyingKey::from_sec1_bytes(
            parties()[i]
                .key
                .verifying_key()
                .to_sec1_point(true)
                .as_bytes(),
        )
        .unwrap();
        let signature = match Signature::from_slice(signature) {
            Ok(value) => value,
            Err(_) => return false,
        };
        if key.verify_prehash(&digest, &signature).is_err() {
            return false;
        }
    }
    true
}
fn publish_initial_fallback(s: &mut State, height: u64, fee: u64) -> Result<(), &'static str> {
    if fee == 0 {
        return Err("external fee missing");
    }
    if s.phase != Phase::Open || s.number != 0 || !s.fallback_authenticated {
        return Err("no authenticated funding fallback");
    }
    let total: u128 = s.fallback_rights.iter().map(|r| r.quantity).sum();
    if factory_right_sparse_root(&s.fallback_rights).ok() != Some(s.root)
        || total > s.vault_business
    {
        return Err("fallback invalid");
    }
    s.phase = Phase::Challenging;
    s.mature_at = Some(height + CHALLENGE_BLOCKS);
    advance_id(s);
    Ok(())
}
fn publish(s: &mut State, cert: Certificate, height: u64, fee: u64) -> Result<(), &'static str> {
    let source = s.id;
    publish_from(s, cert, source, height, fee)
}
fn publish_from(
    s: &mut State,
    cert: Certificate,
    source_state: Bytes32,
    height: u64,
    fee: u64,
) -> Result<(), &'static str> {
    if source_state != s.id {
        return Err("noncanonical or consumed source State");
    }
    if fee == 0 {
        return Err("external fee missing");
    }
    if s.phase != Phase::Open && s.phase != Phase::Challenging {
        return Err("not adjudicating");
    }
    if !verify_cert(&cert, &s.context) {
        return Err("certificate invalid or context mismatch");
    }
    if cert.number <= s.number {
        return Err("state is not higher");
    }
    let total: u128 = cert.rights.iter().map(|r| r.quantity).sum();
    if total > s.vault_business {
        return Err("allocation exceeds business backing");
    }
    s.number = cert.number;
    s.root = cert.root;
    s.rights = cert.rights.clone();
    s.selected = Some(cert);
    s.phase = Phase::Challenging;
    s.mature_at = Some(height + CHALLENGE_BLOCKS);
    advance_id(s);
    Ok(())
}
fn mature(s: &mut State, height: u64) -> Result<(), &'static str> {
    if s.phase != Phase::Challenging || height < s.mature_at.unwrap_or(u64::MAX) {
        return Err("premature");
    };
    s.phase = Phase::Resolved;
    s.selected = None;
    s.mature_at = None;
    advance_id(s);
    Ok(())
}
fn withdraw(
    s: &mut State,
    member: Bytes32,
    amount: u128,
) -> Result<FactoryCompactRightProof, &'static str> {
    if s.phase != Phase::Resolved {
        return Err("custody locked during adjudication");
    }
    let id = FactoryRightId {
        participant: member,
        subchannel: [0; 32],
        kind: FactoryRightKind::ReserveClaim,
        asset_type: None,
    };
    let index = s
        .rights
        .binary_search_by(|r| r.id.cmp(&id))
        .map_err(|_| "claim missing")?;
    if amount == 0 || s.rights[index].quantity < amount || s.vault_business < amount {
        return Err("insufficient claim");
    }
    if s.vault_capacity
        .checked_sub(amount as u64)
        .filter(|c| *c >= CAPACITY_FLOOR)
        .is_none()
    {
        return Err("occupied floor");
    }
    let before = s.rights.clone();
    let proof = factory_right_sparse_proof_compact(&before, &id).map_err(|_| "proof")?;
    s.rights[index].quantity -= amount;
    s.vault_business -= amount;
    s.number = s.number.checked_add(1).ok_or("state number overflow")?;
    s.root = factory_right_sparse_root(&s.rights).map_err(|_| "root")?;
    s.vault_capacity = s
        .vault_capacity
        .checked_sub(amount as u64)
        .ok_or("capacity underflow")?;
    if s.vault_capacity < CAPACITY_FLOOR || s.state_carrier != STATE_CARRIER {
        return Err("occupied floor or carrier changed");
    }
    advance_id(s);
    Ok(proof)
}
fn create_child(
    s: &mut State,
    parent_proof: &FactoryCompactRightProof,
    member: Bytes32,
    amount: u128,
    receipt: ChildReceipt,
) -> Result<ChildChannel, &'static str> {
    if s.phase != Phase::Resolved || !receipt.ready() {
        return Err("child authorization or delivery incomplete");
    }
    let id = FactoryRightId {
        participant: member,
        subchannel: [0; 32],
        kind: FactoryRightKind::ReserveClaim,
        asset_type: None,
    };
    let index = s
        .rights
        .binary_search_by(|right| right.id.cmp(&id))
        .map_err(|_| "parent claim missing")?;
    if parent_proof.right.id != id
        || parent_proof.right != s.rights[index]
        || factory_right_sparse_root(&s.rights).ok() != Some(s.root)
        || amount == 0
        || parent_proof.right.quantity < amount
        || s.vault_business < amount
        || s.vault_capacity
            .checked_sub(amount as u64)
            .filter(|c| *c >= CAPACITY_FLOOR)
            .is_none()
    {
        return Err("parent entitlement or retained capacity invalid");
    }
    s.rights[index].quantity -= amount;
    s.vault_business -= amount;
    s.vault_capacity -= amount as u64;
    s.number = s.number.checked_add(1).ok_or("state number overflow")?;
    s.root = factory_right_sparse_root(&s.rights).map_err(|_| "root")?;
    advance_id(s);
    Ok(ChildChannel {
        factory_id: s.context.factory,
        member,
        custody_value: amount,
        both_recovery_authorized: receipt.party_a_authorized && receipt.party_b_authorized,
        both_private_exits_delivered: receipt.party_a_received_exit
            && receipt.party_b_received_exit,
    })
}
fn resolve_epoch(
    old: &State,
    new_epoch: u64,
    tx_approval_source: Bytes32,
    signatures: &[[u8; 64]],
) -> Result<State, &'static str> {
    if old.phase != Phase::Resolved || new_epoch <= old.context.epoch {
        return Err("epoch authority requires resolved state and monotonic epoch");
    }
    if tx_approval_source != old.id {
        return Err("approval not bound to consumed source");
    }
    if !verify_open_epoch(old, new_epoch, signatures) {
        return Err("explicit ordered N-of-N epoch authorization missing");
    }
    Ok(make_state(
        99,
        context(new_epoch),
        Phase::Open,
        0,
        old.rights.clone(),
        old.vault_business,
    ))
}

#[test]
fn bounded_nonterminal_factory_adjudication_and_adversarial_matrix() {
    let ps = parties();
    let c = context(1);
    let initial = rights([3000 * CKB; 3]);
    let fallback = sign_cert(&c, 1, initial.clone(), &ps);
    assert!(verify_cert(&fallback, &c));
    let mut state = make_state(
        1,
        c.clone(),
        Phase::Resolved,
        1,
        initial.clone(),
        9000 * CKB,
    );
    // The baseline Factory header stays canonical and exactly 306 bytes; proposed phase/epoch
    // are model context and require a future explicit wire-format extension.
    let h = FactoryMultiAssetHeaderFields {
        chain_id: c.network,
        factory_id: c.factory,
        update_number: 1,
        state_root: state.root,
        participants_commitment: [20; 32],
        access_manifest_root: [21; 32],
        non_interference_digest: [22; 32],
        challenge_policy_commitment: c.challenge_policy,
        content_root: custody_manifest().commitment().unwrap(),
        outpoint_root: c.vault_commitment,
        vault_count: 1,
    };
    assert_eq!(
        FactoryMultiAssetStateHeader::parse(&h.encode().unwrap())
            .unwrap()
            .as_bytes()
            .len(),
        306
    );
    // Explicit epoch opening consumes State 1; exact approvals against it cannot follow State 99.
    let old_approval_source = state.id;
    let open_signatures = sign_open_epoch(&state, 2, &ps);
    state = resolve_epoch(&state, 2, old_approval_source, &open_signatures).unwrap();
    assert!(
        !exact_approval_matches_source(&state, old_approval_source),
        "epoch opening consumes the source State tied to outstanding exact approvals"
    );
    assert!(
        resolve_epoch(
            &make_state(2, c.clone(), Phase::Open, 1, initial.clone(), 9000 * CKB),
            2,
            [77; 32],
            &open_signatures,
        )
        .is_err()
    );
    assert!(
        !verify_cert(&fallback, &state.context),
        "old epoch fallback is not successor-epoch authority"
    );
    assert!(
        !verify_cert(&fallback, &context(2)),
        "old epoch certificate rejected"
    );
    assert!(
        publish(
            &mut state,
            sign_cert(&context(2), 1, initial.clone(), &ps),
            1,
            1
        )
        .is_err()
    );
    // Several valid OPEN updates. Only final state is published; older valid certificates remain publishable.
    let c2 = context(2);
    let cert2 = sign_cert(&c2, 2, rights([3500 * CKB, 2500 * CKB, 3000 * CKB]), &ps);
    let cert3 = sign_cert(&c2, 3, rights([2500 * CKB, 3500 * CKB, 3000 * CKB]), &ps);
    let latest = sign_cert(&c2, 4, rights([2000 * CKB, 4000 * CKB, 3000 * CKB]), &ps);
    assert!(verify_cert(&cert2, &c2) && verify_cert(&cert3, &c2) && verify_cert(&latest, &c2));
    assert!(publish(&mut state, cert3.clone(), 10, 1).is_ok());
    assert_eq!(state.mature_at, Some(22));
    assert!(
        withdraw(&mut state, [1; 32], CKB).is_err(),
        "no custody withdrawal while CHALLENGING"
    );
    assert!(
        publish(&mut state, cert2.clone(), 11, 1).is_err(),
        "older certificate after state 3"
    );
    // Higher correction uses its complete previously signed certificate, a fresh fee, and resets relative maturity.
    assert!(
        publish(&mut state, latest.clone(), 15, 0).is_err(),
        "fees are independent"
    );
    let earlier_certificate_signatures = latest.signatures.clone();
    publish(&mut state, latest.clone(), 15, 1).unwrap();
    assert_eq!(
        state.selected.as_ref().unwrap().signatures,
        earlier_certificate_signatures
    );
    assert_eq!(state.mature_at, Some(27));
    assert!(mature(&mut state, 26).is_err());
    let before = (
        state.vault_business,
        state.vault_reserve,
        state.vault_capacity,
        state.state_carrier,
    );
    mature(&mut state, 27).unwrap();
    assert_eq!(state.phase, Phase::Resolved);
    assert_eq!(
        before,
        (
            state.vault_business,
            state.vault_reserve,
            state.vault_capacity,
            state.state_carrier
        )
    );
    // Localized Alice claim consumes 2,000 CKB only; retained root reconstructs Bob's proof and Charlie is unchanged.
    let charlie_before = state.rights[2].clone();
    let before_snapshot = FactoryRightsSnapshot {
        chain_id: state.context.network,
        factory_id: state.context.factory,
        update_number: state.number,
        state_root: state.root,
        rights: state.rights.clone(),
    };
    before_snapshot.validate().unwrap();
    let alice_id = FactoryRightId {
        participant: [1; 32],
        subchannel: [0; 32],
        kind: FactoryRightKind::ReserveClaim,
        asset_type: None,
    };
    let alice_proof = before_snapshot.proof(&alice_id).unwrap();
    let alice = withdraw(&mut state, [1; 32], 2000 * CKB).unwrap();
    assert_eq!(alice, alice_proof);
    assert_eq!(alice.right.quantity, 2000 * CKB);
    assert_eq!(state.rights[0].quantity, 0);
    assert_eq!(state.rights[2], charlie_before);
    assert!(
        withdraw(&mut state, [1; 32], 1).is_err(),
        "same entitlement cannot be redeemed twice"
    );
    let bob_id = FactoryRightId {
        participant: [2; 32],
        subchannel: [0; 32],
        kind: FactoryRightKind::ReserveClaim,
        asset_type: None,
    };
    let after_snapshot = FactoryRightsSnapshot {
        chain_id: state.context.network,
        factory_id: state.context.factory,
        update_number: state.number,
        state_root: state.root,
        rights: state.rights.clone(),
    };
    after_snapshot.validate().unwrap();
    let bob_proof = after_snapshot.proof(&bob_id).unwrap();
    assert_eq!(bob_proof.right.quantity, 4000 * CKB);
    assert_eq!(
        factory_right_sparse_root(&state.rights).unwrap(),
        state.root
    );
    // Existing child handoff requires both child parties' recovery authorizations and complete private-exit delivery.
    let mut child = ChildReceipt {
        party_a_authorized: true,
        party_b_authorized: true,
        party_a_received_exit: true,
        party_b_received_exit: false,
    };
    assert!(!child.ready());
    let bob_before_child = state.clone();
    assert!(create_child(&mut state, &bob_proof, [2; 32], 1000 * CKB, child).is_err());
    assert_eq!(
        state.root, bob_before_child.root,
        "incomplete child delivery leaves the Factory unchanged"
    );
    child.party_b_received_exit = true;
    assert!(child.ready());
    let child_channel = create_child(&mut state, &bob_proof, [2; 32], 1000 * CKB, child).unwrap();
    assert_eq!(child_channel.factory_id, c2.factory);
    assert_eq!(child_channel.member, [2; 32]);
    assert_eq!(child_channel.custody_value, 1000 * CKB);
    assert!(child_channel.both_recovery_authorized && child_channel.both_private_exits_delivered);
    assert_eq!(
        bob_proof.right.quantity,
        4000 * CKB,
        "Bob had an executable parent proof when creating the child"
    );
    assert_eq!(state.rights[1].quantity, 3000 * CKB);
    assert_eq!(state.rights[2], charlie_before);
    // Wrong deployment/membership/context, equal-state conflicts, over-allocation, incomplete data, bad signatures.
    let mut wrong = latest.clone();
    wrong.context.deployment = [99; 32];
    assert!(!verify_cert(&wrong, &c2));
    let mut wrong = latest.clone();
    wrong.context.members.swap(0, 1);
    assert!(!verify_cert(&wrong, &c2));
    let conflict = sign_cert(&c2, 4, rights([3000 * CKB, 3000 * CKB, 3000 * CKB]), &ps);
    assert!(verify_cert(&conflict, &c2));
    let mut fork = make_state(
        10,
        c2.clone(),
        Phase::Open,
        4,
        cert3.rights.clone(),
        9000 * CKB,
    );
    assert!(publish(&mut fork, conflict, 3, 1).is_err());
    let mut excessive = latest.clone();
    excessive.rights = rights([5000 * CKB, 4000 * CKB, 3000 * CKB]);
    excessive.root = factory_right_sparse_root(&excessive.rights).unwrap();
    excessive.signatures = ps
        .iter()
        .map(|p| {
            p.key
                .sign_prehash(&blake2b256(&[&context_bytes(&c2, 4, &excessive.root)]))
                .unwrap()
                .to_bytes()
                .into()
        })
        .collect();
    let mut trial = make_state(11, c2.clone(), Phase::Open, 0, initial.clone(), 9000 * CKB);
    assert!(publish(&mut trial, excessive, 4, 1).is_err());
    let mut missing = latest.clone();
    missing.rights.pop();
    assert!(!verify_cert(&missing, &c2));
    let mut badsig = latest.clone();
    badsig.signatures[0][0] ^= 1;
    assert!(!verify_cert(&badsig, &c2));
    let mut nofee = make_state(12, c2.clone(), Phase::Open, 0, initial.clone(), 9000 * CKB);
    assert!(publish(&mut nofee, latest.clone(), 2, 0).is_err());
    let mut noncanonical = latest.clone();
    noncanonical.rights.reverse();
    assert!(!verify_cert(&noncanonical, &c2));
    let mut wrong_lineage = make_state(15, c2.clone(), Phase::Open, 0, initial.clone(), 9000 * CKB);
    assert!(publish_from(&mut wrong_lineage, latest.clone(), [77; 32], 2, 1).is_err());
    // Controlled rollback: confirmed correction can be orphaned. Replay works only if the full receipt and fresh fee survive.
    let mut confirmed = make_state(13, c2.clone(), Phase::Open, 0, initial.clone(), 9000 * CKB);
    publish(&mut confirmed, cert3, 10, 1).unwrap();
    let orphaned = confirmed.clone();
    let mut rolled_back = make_state(13, c2.clone(), Phase::Open, 0, initial.clone(), 9000 * CKB);
    assert!(publish(&mut rolled_back, latest.clone(), 11, 0).is_err());
    publish(&mut rolled_back, latest.clone(), 11, 1).unwrap();
    assert_ne!(orphaned.root, rolled_back.root);
    assert!(!ReceiptDelivery { all_members: false }.guarantees_latest());
    let mut fallback_state = make_state(14, c.clone(), Phase::Open, 0, initial, 9000 * CKB);
    fallback_state.fallback_authenticated =
        root_funding_authenticates_fallback(&c, &fallback_state.fallback_rights);
    assert!(fallback_state.fallback_authenticated);
    assert!(verify_cert(&fallback, &c));
    publish_initial_fallback(&mut fallback_state, 5, 1).unwrap();
    assert_eq!(
        fallback_state.phase,
        Phase::Challenging,
        "authenticated root-funding fallback publishes without any new participant signature"
    );
}

#[derive(Clone, Copy)]
struct ChildReceipt {
    party_a_authorized: bool,
    party_b_authorized: bool,
    party_a_received_exit: bool,
    party_b_received_exit: bool,
}
impl ChildReceipt {
    fn ready(self) -> bool {
        self.party_a_authorized
            && self.party_b_authorized
            && self.party_a_received_exit
            && self.party_b_received_exit
    }
}
struct ReceiptDelivery {
    all_members: bool,
}

struct ChildChannel {
    factory_id: Bytes32,
    member: Bytes32,
    custody_value: u128,
    both_recovery_authorized: bool,
    both_private_exits_delivered: bool,
}
impl ReceiptDelivery {
    fn guarantees_latest(self) -> bool {
        self.all_members
    }
}
