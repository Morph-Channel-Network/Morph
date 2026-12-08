#![allow(dead_code)]
use k256::ecdsa::{
    Signature, SigningKey, VerifyingKey,
    signature::hazmat::{PrehashSigner, PrehashVerifier},
};
use morph_core::*;
use morph_script_common::factory_multi_asset::{
    FactoryMultiAssetHeaderFields, FactoryMultiAssetStateHeader,
};
use serde::{Deserialize, Serialize};

pub const CKB: u128 = 100_000_000;
pub const VAULT_FLOOR: u64 = 500 * 100_000_000;
pub const STATE_CARRIER: u64 = 600 * 100_000_000;
pub const CHALLENGE_BLOCKS: u64 = 12;
const CERT_DOMAIN: &[u8] = b"CKB_MORPH_WO06_RIGHTS_CERT_V2";
const OPEN_DOMAIN: &[u8] = b"CKB_MORPH_WO06_OPEN_EPOCH_V2";
pub const ALICE: Bytes32 = [1; 32];
pub const BOB: Bytes32 = [2; 32];
pub const CHARLIE: Bytes32 = [3; 32];

fn hash_parts(parts: &[&[u8]]) -> Bytes32 {
    blake2b256(&parts.concat())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Resolved,
    Open,
    Challenging,
}
#[derive(Clone)]
pub struct Party {
    pub id: Bytes32,
    pub key: SigningKey,
}
pub fn parties() -> [Party; 3] {
    [1u8, 2, 3].map(|i| Party {
        id: [i; 32],
        key: SigningKey::from_bytes((&[i; 32]).into()).expect("fixture key"),
    })
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ModelError {
    MissingExternalFee,
    WrongPhase,
    InvalidSignature,
    InvalidCertificate,
    WrongEpoch,
    SequenceNotHigher,
    BackingExceeded,
    InvalidRights,
    ArithmeticOverflow,
    Premature,
    InvalidProof,
    InvalidTouchAuthority,
    IncompleteChildEvidence,
    Equivocation,
    InvalidLineage,
}
pub type ModelResult<T> = std::result::Result<T, ModelError>;
#[derive(Clone, Copy, Debug)]
pub struct FeeInput {
    pub external_cell: bool,
    pub capacity: u64,
}
pub const FEE_OK: FeeInput = FeeInput {
    external_cell: true,
    capacity: 10_000,
};
impl FeeInput {
    fn require(self) -> ModelResult<()> {
        if self.external_cell && self.capacity > 0 {
            Ok(())
        } else {
            Err(ModelError::MissingExternalFee)
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Custody {
    pub manifest: MultiAssetManifest,
    pub outpoints: Vec<MultiAssetOutPoint>,
    pub state_carrier: u64,
}
impl Custody {
    pub fn new(business_ckb: u64, seed: u8) -> Self {
        Self {
            manifest: MultiAssetManifest {
                vaults: vec![MultiAssetVault {
                    asset: VaultAsset::Ckb,
                    lock_hash: [40; 32],
                    value: MultiAssetValue {
                        reserve: VAULT_FLOOR,
                        business_ckb,
                        amount: 0,
                    },
                }],
            },
            outpoints: vec![MultiAssetOutPoint {
                tx_hash: [seed; 32],
                index: 0,
            }],
            state_carrier: STATE_CARRIER,
        }
    }
    pub fn business(&self) -> u64 {
        self.manifest.vaults[0].value.business_ckb
    }
    pub fn reserve(&self) -> u64 {
        self.manifest.vaults[0].value.reserve
    }
    pub fn vault_commitment(&self) -> Bytes32 {
        multi_asset_outpoint_commitment(&self.manifest, &self.outpoints).expect("Vault commitment")
    }
    pub fn commitment(&self) -> Bytes32 {
        let vault = self.vault_commitment();
        hash_parts(&[
            b"WO06_COMPLETE_CUSTODY_CONTEXT",
            &vault,
            &self.state_carrier.to_le_bytes(),
        ])
    }
    pub fn content_commitment(&self) -> Bytes32 {
        self.manifest.commitment().expect("manifest")
    }
    pub fn validate(&self) -> ModelResult<()> {
        if self.manifest.vaults.len() != 1
            || self.manifest.vaults[0].asset != VaultAsset::Ckb
            || self.outpoints.len() != 1
            || self.reserve() < VAULT_FLOOR
            || self.state_carrier != STATE_CARRIER
        {
            return Err(ModelError::InvalidRights);
        }
        self.reserve()
            .checked_add(self.business())
            .ok_or(ModelError::ArithmeticOverflow)?;
        Ok(())
    }
    fn set_business(&mut self, new_business: u64, revision: u64, action: &[u8]) -> ModelResult<()> {
        let cap = self
            .reserve()
            .checked_add(new_business)
            .ok_or(ModelError::ArithmeticOverflow)?;
        if cap < VAULT_FLOOR || self.state_carrier != STATE_CARRIER {
            return Err(ModelError::InvalidRights);
        }
        let old = self.outpoints[0].clone();
        self.manifest.vaults[0].value.business_ckb = new_business;
        let content = self.content_commitment();
        let ix = old.index.to_le_bytes();
        let rev = revision.to_le_bytes();
        let tx = hash_parts(&[
            b"WO06_SYNTHETIC_LINEAGE",
            &old.tx_hash,
            &ix,
            &rev,
            action,
            &content,
        ]);
        self.outpoints[0] = MultiAssetOutPoint {
            tx_hash: tx,
            index: 0,
        };
        self.validate()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochContext {
    pub network: Bytes32,
    pub deployment: Bytes32,
    pub factory: Bytes32,
    pub members: [Bytes32; 3],
    pub participants_commitment: Bytes32,
    pub serial: u64,
    pub epoch_id: Bytes32,
    pub opening_state_outpoint: MultiAssetOutPoint,
    pub opening_rights_root: Bytes32,
    pub opening_custody_commitment: Bytes32,
    pub challenge_policy: Bytes32,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    pub outpoint: MultiAssetOutPoint,
    pub canonical_revision: u64,
    pub phase: Phase,
    pub epoch_serial: u64,
    pub epoch: Option<EpochContext>,
    pub members: [Bytes32; 3],
    pub rights: Vec<FactoryRight>,
    pub rights_root: Bytes32,
    pub custody: Custody,
    pub opening_fallback: Vec<FactoryRight>,
    pub selected_sequence: u64,
    pub maturity_height: Option<u64>,
}
#[derive(Clone, Debug)]
pub struct Certificate {
    pub epoch_id: Bytes32,
    pub sequence: u64,
    pub rights: Vec<FactoryRight>,
    pub root: Bytes32,
    pub signature_witness: Vec<u8>,
}

#[derive(Clone)]
pub struct ExactTransactionApproval {
    pub source_state: MultiAssetOutPoint,
    pub source_revision: u64,
    pub header: [u8; 306],
    pub transaction_hash: Bytes32,
    pub signature_witness: Vec<u8>,
}

#[derive(Clone)]
pub struct RootFundingAuthorization {
    pub transaction_hash: Bytes32,
    pub header: [u8; 306],
    pub signature_witness: Vec<u8>,
}

pub fn claim(member: Bytes32, amount: u128) -> FactoryRight {
    FactoryRight {
        id: FactoryRightId {
            participant: member,
            subchannel: [0; 32],
            kind: FactoryRightKind::ReserveClaim,
            asset_type: None,
        },
        quantity: amount,
    }
}
pub fn allocation(q: [u128; 3]) -> Vec<FactoryRight> {
    [ALICE, BOB, CHARLIE]
        .into_iter()
        .zip(q)
        .map(|(id, n)| claim(id, n))
        .collect()
}
pub fn initial_state(ps: &[Party; 3]) -> State {
    let rights = allocation([3000 * CKB; 3]);
    let root = factory_right_sparse_root(&rights).unwrap();
    State {
        outpoint: MultiAssetOutPoint {
            tx_hash: [50; 32],
            index: 0,
        },
        canonical_revision: 1,
        phase: Phase::Resolved,
        epoch_serial: 0,
        epoch: None,
        members: [ps[0].id, ps[1].id, ps[2].id],
        rights,
        rights_root: root,
        custody: Custody::new((9000 * CKB) as u64, 51),
        opening_fallback: vec![],
        selected_sequence: 0,
        maturity_height: None,
    }
}
fn participant_commitment(ps: &[Party; 3]) -> Bytes32 {
    let ms: Vec<_> = ps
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
    factory_membership_commitment(&ms).expect("membership")
}

fn derive_epoch_id(
    s: &State,
    serial: u64,
    root: Bytes32,
    custody: Bytes32,
    ps: &[Party; 3],
) -> Bytes32 {
    let serial = serial.to_le_bytes();
    let index = s.outpoint.index.to_le_bytes();
    let member_commit = participant_commitment(ps);
    hash_parts(&[
        b"WO06_EPOCH_ID_NO_TX_FIXED_POINT",
        &s.outpoint.tx_hash,
        &index,
        &serial,
        &root,
        &custody,
        &[60; 32],
        &[61; 32],
        &[62; 32],
        &member_commit,
        &[63; 32],
    ])
}
pub fn proposed_epoch_context(s: &State, ps: &[Party; 3]) -> ModelResult<EpochContext> {
    validate_backing(&s.rights, s.rights_root, &s.members, &s.custody)?;
    let serial = s
        .epoch_serial
        .checked_add(1)
        .ok_or(ModelError::ArithmeticOverflow)?;
    let root = factory_right_sparse_root(&s.rights).map_err(|_| ModelError::InvalidRights)?;
    let custody = s.custody.commitment();
    let member_commit = participant_commitment(ps);
    Ok(EpochContext {
        network: [60; 32],
        deployment: [61; 32],
        factory: [62; 32],
        members: s.members,
        participants_commitment: member_commit,
        serial,
        epoch_id: derive_epoch_id(s, serial, root, custody, ps),
        opening_state_outpoint: s.outpoint.clone(),
        opening_rights_root: root,
        opening_custody_commitment: custody,
        challenge_policy: [63; 32],
    })
}
fn open_digest(c: &EpochContext, revision: u64) -> Bytes32 {
    let seq = c.serial.to_le_bytes();
    let rev = revision.to_le_bytes();
    let ix = c.opening_state_outpoint.index.to_le_bytes();
    hash_parts(&[
        OPEN_DOMAIN,
        &c.network,
        &c.deployment,
        &c.factory,
        &c.participants_commitment,
        &seq,
        &c.epoch_id,
        &c.opening_state_outpoint.tx_hash,
        &ix,
        &rev,
        &c.opening_rights_root,
        &c.opening_custody_commitment,
        &c.challenge_policy,
    ])
}
fn encode_n_of_n(digest: Bytes32, ps: &[Party; 3]) -> Vec<u8> {
    let sigs: Vec<_> = ps
        .iter()
        .map(|p| {
            let s: Signature = p.key.sign_prehash(&digest).expect("prehash");
            FactoryParticipantSignature {
                participant: p.id,
                pubkey_sec1: p
                    .key
                    .verifying_key()
                    .to_sec1_point(true)
                    .as_bytes()
                    .to_vec(),
                signature: s.to_bytes().to_vec(),
            }
        })
        .collect();
    encode_factory_all_participant_signatures(&sigs).expect("FactorySignatureWitness")
}
fn verify_n_of_n(
    digest: Bytes32,
    witness: &[u8],
    members: &[Bytes32; 3],
    commitment: Bytes32,
) -> ModelResult<()> {
    let w = morph_script_common::FactorySignatureWitness::parse(witness)
        .map_err(|_| ModelError::InvalidSignature)?;
    if w.count() != 3 || w.participants_commitment() != commitment {
        return Err(ModelError::InvalidSignature);
    }
    for i in 0..3 {
        if w.participant(i) != &members[i][..] {
            return Err(ModelError::InvalidSignature);
        }
        let k =
            VerifyingKey::from_sec1_bytes(w.pubkey(i)).map_err(|_| ModelError::InvalidSignature)?;
        let sig =
            Signature::from_slice(w.signature(i)).map_err(|_| ModelError::InvalidSignature)?;
        k.verify_prehash(&digest, &sig)
            .map_err(|_| ModelError::InvalidSignature)?;
    }
    Ok(())
}
pub fn sign_opening(s: &State, c: &EpochContext, ps: &[Party; 3]) -> Vec<u8> {
    encode_n_of_n(open_digest(c, s.canonical_revision), ps)
}

fn bump(s: &mut State, action: &[u8]) -> ModelResult<()> {
    let next = s
        .canonical_revision
        .checked_add(1)
        .ok_or(ModelError::ArithmeticOverflow)?;
    let ix = s.outpoint.index.to_le_bytes();
    let rev = next.to_le_bytes();
    let root = s.rights_root;
    let custody = s.custody.commitment();
    let phase = [match s.phase {
        Phase::Resolved => 0,
        Phase::Open => 1,
        Phase::Challenging => 2,
    }];
    let epoch = s.epoch.as_ref().map(|c| c.epoch_id).unwrap_or([0; 32]);
    let sequence = s.selected_sequence.to_le_bytes();
    let serial = s.epoch_serial.to_le_bytes();
    let maturity_present = [u8::from(s.maturity_height.is_some())];
    let maturity = s.maturity_height.unwrap_or(0).to_le_bytes();
    let tx = hash_parts(&[
        b"WO06_STATE_OUTPOINT",
        &s.outpoint.tx_hash,
        &ix,
        &rev,
        action,
        &root,
        &custody,
        &phase,
        &epoch,
        &serial,
        &sequence,
        &maturity_present,
        &maturity,
    ]);
    s.outpoint = MultiAssetOutPoint {
        tx_hash: tx,
        index: 0,
    };
    s.canonical_revision = next;
    Ok(())
}
fn atomic<T>(s: &mut State, f: impl FnOnce(&mut State) -> ModelResult<T>) -> ModelResult<T> {
    let mut n = s.clone();
    let value = f(&mut n)?;
    *s = n;
    Ok(value)
}
pub fn open_epoch(
    s: &mut State,
    c: EpochContext,
    witness: &[u8],
    fee: FeeInput,
    ps: &[Party; 3],
) -> ModelResult<()> {
    atomic(s, |n| {
        fee.require()?;
        if n.phase != Phase::Resolved {
            return Err(ModelError::WrongPhase);
        }
        let expected = proposed_epoch_context(n, ps)?;
        if c != expected {
            return Err(ModelError::WrongEpoch);
        }
        verify_n_of_n(
            open_digest(&c, n.canonical_revision),
            witness,
            &n.members,
            c.participants_commitment,
        )?;
        n.epoch_serial = c.serial;
        n.epoch = Some(c.clone());
        n.phase = Phase::Open;
        n.selected_sequence = 0;
        n.opening_fallback = n.rights.clone();
        bump(n, &c.epoch_id)?;
        Ok(())
    })
}

pub fn validate_rights(rights: &[FactoryRight], members: &[Bytes32; 3]) -> ModelResult<u128> {
    let mut expected = [
        claim(members[0], 0),
        claim(members[1], 0),
        claim(members[2], 0),
    ];
    expected.sort_by(|a, b| a.id.cmp(&b.id));
    if rights.len() != 3
        || rights.windows(2).any(|p| p[0].id >= p[1].id)
        || rights.iter().zip(&expected).any(|(r, e)| r.id != e.id)
    {
        return Err(ModelError::InvalidRights);
    }
    rights.iter().try_fold(0u128, |sum, r| {
        sum.checked_add(r.quantity)
            .ok_or(ModelError::ArithmeticOverflow)
    })
}
pub fn validate_backing(
    rights: &[FactoryRight],
    expected_root: Bytes32,
    members: &[Bytes32; 3],
    custody: &Custody,
) -> ModelResult<()> {
    custody.validate()?;
    if factory_right_sparse_root(rights).map_err(|_| ModelError::InvalidRights)? != expected_root {
        return Err(ModelError::InvalidRights);
    }
    let total = validate_rights(rights, members)?;
    if total > u128::from(custody.business()) {
        return Err(ModelError::BackingExceeded);
    }
    Ok(())
}
fn certificate_digest(c: &EpochContext, sequence: u64, root: Bytes32) -> Bytes32 {
    let seq = sequence.to_le_bytes();
    hash_parts(&[
        CERT_DOMAIN,
        &c.network,
        &c.deployment,
        &c.factory,
        &c.participants_commitment,
        &c.serial.to_le_bytes(),
        &c.epoch_id,
        &c.opening_custody_commitment,
        &c.challenge_policy,
        &root,
        &seq,
    ])
}
pub fn sign_certificate(
    c: &EpochContext,
    sequence: u64,
    rights: Vec<FactoryRight>,
    ps: &[Party; 3],
) -> ModelResult<Certificate> {
    let root = factory_right_sparse_root(&rights).map_err(|_| ModelError::InvalidRights)?;
    let witness = encode_n_of_n(certificate_digest(c, sequence, root), ps);
    Ok(Certificate {
        epoch_id: c.epoch_id,
        sequence,
        rights,
        root,
        signature_witness: witness,
    })
}
pub fn verify_certificate(
    cert: &Certificate,
    c: &EpochContext,
    members: &[Bytes32; 3],
) -> ModelResult<()> {
    if cert.epoch_id != c.epoch_id {
        return Err(ModelError::WrongEpoch);
    }
    if factory_right_sparse_root(&cert.rights).map_err(|_| ModelError::InvalidCertificate)?
        != cert.root
    {
        return Err(ModelError::InvalidCertificate);
    }
    verify_n_of_n(
        certificate_digest(c, cert.sequence, cert.root),
        &cert.signature_witness,
        members,
        c.participants_commitment,
    )
}
pub fn publish(s: &mut State, cert: &Certificate, height: u64, fee: FeeInput) -> ModelResult<()> {
    atomic(s, |n| {
        fee.require()?;
        if n.phase != Phase::Open && n.phase != Phase::Challenging {
            return Err(ModelError::WrongPhase);
        }
        let c = n.epoch.as_ref().ok_or(ModelError::WrongEpoch)?;
        verify_certificate(cert, c, &n.members)?;
        if cert.sequence <= n.selected_sequence {
            return Err(ModelError::SequenceNotHigher);
        }
        validate_backing(&cert.rights, cert.root, &n.members, &n.custody)?;
        let deadline = height
            .checked_add(CHALLENGE_BLOCKS)
            .ok_or(ModelError::ArithmeticOverflow)?;
        n.rights = cert.rights.clone();
        n.rights_root = cert.root;
        n.selected_sequence = cert.sequence;
        n.phase = Phase::Challenging;
        n.maturity_height = Some(deadline);
        bump(n, b"publish")?;
        Ok(())
    })
}
pub fn publish_fallback(s: &mut State, height: u64, fee: FeeInput) -> ModelResult<()> {
    atomic(s, |n| {
        fee.require()?;
        if n.phase != Phase::Open || n.selected_sequence != 0 {
            return Err(ModelError::WrongPhase);
        }
        let c = n.epoch.as_ref().ok_or(ModelError::WrongEpoch)?;
        if factory_right_sparse_root(&n.opening_fallback).map_err(|_| ModelError::InvalidRights)?
            != c.opening_rights_root
            || n.custody.commitment() != c.opening_custody_commitment
        {
            return Err(ModelError::InvalidCertificate);
        }
        validate_backing(
            &n.opening_fallback,
            c.opening_rights_root,
            &n.members,
            &n.custody,
        )?;
        let deadline = height
            .checked_add(CHALLENGE_BLOCKS)
            .ok_or(ModelError::ArithmeticOverflow)?;
        n.rights = n.opening_fallback.clone();
        n.rights_root = c.opening_rights_root;
        n.phase = Phase::Challenging;
        n.maturity_height = Some(deadline);
        bump(n, b"fallback")?;
        Ok(())
    })
}
pub fn mature(s: &mut State, height: u64, fee: FeeInput) -> ModelResult<()> {
    atomic(s, |n| {
        fee.require()?;
        if n.phase != Phase::Challenging {
            return Err(ModelError::WrongPhase);
        }
        if height < n.maturity_height.ok_or(ModelError::Premature)? {
            return Err(ModelError::Premature);
        }
        n.phase = Phase::Resolved;
        n.maturity_height = None;
        bump(n, b"maturity")?;
        Ok(())
    })
}

fn touch_digest(
    s: &State,
    action: &[u8],
    member: Bytes32,
    amount: u128,
    intent: Bytes32,
) -> Bytes32 {
    let rev = s.canonical_revision.to_le_bytes();
    let qty = amount.to_le_bytes();
    let epoch = s.epoch.as_ref().map(|c| c.epoch_id).unwrap_or([0; 32]);
    hash_parts(&[
        b"WO06_TOUCHED_AUTH",
        action,
        &epoch,
        &s.outpoint.tx_hash,
        &s.outpoint.index.to_le_bytes(),
        &rev,
        &s.rights_root,
        &s.custody.commitment(),
        &member,
        &qty,
        &intent,
    ])
}
#[derive(Clone, Debug)]
pub struct TouchAuthorization {
    pub participant: Bytes32,
    pub pubkey: Vec<u8>,
    pub signature: Vec<u8>,
}
pub fn sign_touch(
    s: &State,
    action: &[u8],
    member: Bytes32,
    amount: u128,
    intent: Bytes32,
    party: &Party,
) -> TouchAuthorization {
    let sig: Signature = party
        .key
        .sign_prehash(&touch_digest(s, action, member, amount, intent))
        .unwrap();
    TouchAuthorization {
        participant: party.id,
        pubkey: party
            .key
            .verifying_key()
            .to_sec1_point(true)
            .as_bytes()
            .to_vec(),
        signature: sig.to_bytes().to_vec(),
    }
}
fn verify_touch(
    s: &State,
    action: &[u8],
    member: Bytes32,
    amount: u128,
    intent: Bytes32,
    auth: &TouchAuthorization,
    ps: &[Party; 3],
) -> ModelResult<()> {
    let i = s
        .members
        .iter()
        .position(|id| *id == member)
        .ok_or(ModelError::InvalidTouchAuthority)?;
    if auth.participant != member
        || auth.pubkey != ps[i].key.verifying_key().to_sec1_point(true).as_bytes()
    {
        return Err(ModelError::InvalidTouchAuthority);
    }
    let key = VerifyingKey::from_sec1_bytes(&auth.pubkey)
        .map_err(|_| ModelError::InvalidTouchAuthority)?;
    let sig =
        Signature::from_slice(&auth.signature).map_err(|_| ModelError::InvalidTouchAuthority)?;
    key.verify_prehash(&touch_digest(s, action, member, amount, intent), &sig)
        .map_err(|_| ModelError::InvalidTouchAuthority)
}
pub fn sign_touch_for(
    s: &State,
    action: &[u8],
    member: Bytes32,
    amount: u128,
    intent: Bytes32,
    party: &Party,
) -> TouchAuthorization {
    sign_touch(s, action, member, amount, intent, party)
}
fn right_ix(s: &State, id: Bytes32) -> ModelResult<usize> {
    s.rights
        .iter()
        .position(|r| r.id.participant == id)
        .ok_or(ModelError::InvalidRights)
}
fn rotate_custody(s: &mut State, business: u64, action: &[u8]) -> ModelResult<()> {
    let rev = s
        .canonical_revision
        .checked_add(1)
        .ok_or(ModelError::ArithmeticOverflow)?;
    s.custody.set_business(business, rev, action)
}

pub fn withdraw(
    s: &mut State,
    member: Bytes32,
    amount: u128,
    payout_lock: Bytes32,
    proof: &FactoryCompactRightProof,
    auth: &TouchAuthorization,
    fee: FeeInput,
    ps: &[Party; 3],
) -> ModelResult<()> {
    atomic(s, |n| {
        fee.require()?;
        if n.phase != Phase::Resolved {
            return Err(ModelError::WrongPhase);
        }
        verify_touch(n, b"reduced-release", member, amount, payout_lock, auth, ps)?;
        verify_factory_right_compact_proof(n.rights_root, proof)
            .map_err(|_| ModelError::InvalidProof)?;
        let ix = right_ix(n, member)?;
        if proof.right != n.rights[ix]
            || proof.right.id != claim(member, proof.right.quantity).id
            || amount == 0
            || proof.right.quantity < amount
        {
            return Err(ModelError::InvalidProof);
        }
        validate_rights(&n.rights, &n.members)?;
        let delta = u64::try_from(amount).map_err(|_| ModelError::ArithmeticOverflow)?;
        let business = n
            .custody
            .business()
            .checked_sub(delta)
            .ok_or(ModelError::BackingExceeded)?;
        n.rights[ix].quantity = n.rights[ix]
            .quantity
            .checked_sub(amount)
            .ok_or(ModelError::BackingExceeded)?;
        n.rights_root =
            factory_right_sparse_root(&n.rights).map_err(|_| ModelError::InvalidRights)?;
        rotate_custody(n, business, b"withdraw")?;
        validate_backing(&n.rights, n.rights_root, &n.members, &n.custody)?;
        bump(n, b"withdraw")?;
        Ok(())
    })
}
pub fn deposit(
    s: &mut State,
    member: Bytes32,
    amount: u128,
    intent: Bytes32,
    auth: &TouchAuthorization,
    fee: FeeInput,
    ps: &[Party; 3],
) -> ModelResult<()> {
    atomic(s, |n| {
        fee.require()?;
        if n.phase != Phase::Resolved {
            return Err(ModelError::WrongPhase);
        }
        verify_touch(n, b"reduced-deposit", member, amount, intent, auth, ps)?;
        if amount == 0 {
            return Err(ModelError::InvalidRights);
        }
        let ix = right_ix(n, member)?;
        let d = u64::try_from(amount).map_err(|_| ModelError::ArithmeticOverflow)?;
        let business = n
            .custody
            .business()
            .checked_add(d)
            .ok_or(ModelError::ArithmeticOverflow)?;
        n.rights[ix].quantity = n.rights[ix]
            .quantity
            .checked_add(amount)
            .ok_or(ModelError::ArithmeticOverflow)?;
        n.rights_root =
            factory_right_sparse_root(&n.rights).map_err(|_| ModelError::InvalidRights)?;
        rotate_custody(n, business, b"deposit")?;
        validate_backing(&n.rights, n.rights_root, &n.members, &n.custody)?;
        bump(n, b"deposit")?;
        Ok(())
    })
}

#[derive(Clone)]
pub struct ChildParty {
    pub id: Bytes32,
    pub key: SigningKey,
}
#[derive(Clone)]
pub struct ChildEvidence {
    pub parties: [ChildParty; 2],
    pub exit_commitment: Bytes32,
    pub recovery_signatures: [Vec<u8>; 2],
    pub delivery_receipts: [Vec<u8>; 2],
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChildChannel {
    pub custody: Custody,
    pub exit_commitment: Bytes32,
    pub child_rights: [u128; 2],
    pub external_capacity: u64,
}
fn child_digest(
    s: &State,
    member: Bytes32,
    amount: u128,
    exit: Bytes32,
    ids: [Bytes32; 2],
) -> Bytes32 {
    hash_parts(&[
        b"WO06_CHILD_INTENT",
        &s.outpoint.tx_hash,
        &s.rights_root,
        &s.custody.commitment(),
        &member,
        &amount.to_le_bytes(),
        &exit,
        &ids[0],
        &ids[1],
    ])
}
pub fn child_parties() -> [ChildParty; 2] {
    [4u8, 5].map(|i| ChildParty {
        id: [i; 32],
        key: SigningKey::from_bytes((&[i; 32]).into()).unwrap(),
    })
}
pub fn make_child_evidence(
    s: &State,
    member: Bytes32,
    amount: u128,
    exit: Bytes32,
    parties: [ChildParty; 2],
) -> ChildEvidence {
    let ids = [parties[0].id, parties[1].id];
    let d = child_digest(s, member, amount, exit, ids);
    let recovery_signatures: [Vec<u8>; 2] = std::array::from_fn(|i| {
        let signature: Signature = parties[i].key.sign_prehash(&d).unwrap();
        signature.to_bytes().to_vec()
    });
    let delivery_receipts: [Vec<u8>; 2] = std::array::from_fn(|i| {
        let signature: Signature = parties[i]
            .key
            .sign_prehash(&hash_parts(&[b"WO06_EXIT_DELIVERED", &d, &exit, &ids[i]]))
            .unwrap();
        signature.to_bytes().to_vec()
    });
    ChildEvidence {
        parties,
        exit_commitment: exit,
        recovery_signatures,
        delivery_receipts,
    }
}
fn verify_child(
    s: &State,
    member: Bytes32,
    amount: u128,
    e: &ChildEvidence,
) -> ModelResult<Bytes32> {
    let ids = [e.parties[0].id, e.parties[1].id];
    if ids[0] == ids[1] {
        return Err(ModelError::IncompleteChildEvidence);
    }
    let d = child_digest(s, member, amount, e.exit_commitment, ids);
    for i in 0..2 {
        let k = e.parties[i].key.verifying_key();
        let rs = Signature::from_slice(&e.recovery_signatures[i])
            .map_err(|_| ModelError::IncompleteChildEvidence)?;
        k.verify_prehash(&d, &rs)
            .map_err(|_| ModelError::IncompleteChildEvidence)?;
        let ds = Signature::from_slice(&e.delivery_receipts[i])
            .map_err(|_| ModelError::IncompleteChildEvidence)?;
        k.verify_prehash(
            &hash_parts(&[b"WO06_EXIT_DELIVERED", &d, &e.exit_commitment, &ids[i]]),
            &ds,
        )
        .map_err(|_| ModelError::IncompleteChildEvidence)?;
    }
    Ok(d)
}
pub fn create_child(
    s: &mut State,
    member: Bytes32,
    amount: u128,
    proof: &FactoryCompactRightProof,
    e: &ChildEvidence,
    auth: &TouchAuthorization,
    fee: FeeInput,
    ps: &[Party; 3],
) -> ModelResult<ChildChannel> {
    atomic(s, |n| {
        fee.require()?;
        if n.phase != Phase::Resolved {
            return Err(ModelError::WrongPhase);
        }
        verify_factory_right_compact_proof(n.rights_root, proof)
            .map_err(|_| ModelError::InvalidProof)?;
        let intent = verify_child(n, member, amount, e)?;
        verify_touch(n, b"reduced-child", member, amount, intent, auth, ps)?;
        let ix = right_ix(n, member)?;
        if proof.right != n.rights[ix]
            || proof.right.id != claim(member, proof.right.quantity).id
            || amount == 0
            || proof.right.quantity < amount
        {
            return Err(ModelError::InvalidProof);
        }
        let d = u64::try_from(amount).map_err(|_| ModelError::ArithmeticOverflow)?;
        let business = n
            .custody
            .business()
            .checked_sub(d)
            .ok_or(ModelError::BackingExceeded)?;
        n.rights[ix].quantity = n.rights[ix]
            .quantity
            .checked_sub(amount)
            .ok_or(ModelError::BackingExceeded)?;
        n.rights_root =
            factory_right_sparse_root(&n.rights).map_err(|_| ModelError::InvalidRights)?;
        rotate_custody(n, business, b"child-parent")?;
        validate_backing(&n.rights, n.rights_root, &n.members, &n.custody)?;
        let mut child = Custody::new(d, 70);
        child.manifest.vaults[0].lock_hash = [71; 32];
        child.outpoints[0].tx_hash = hash_parts(&[
            b"WO06_SYNTHETIC_CHILD_LINEAGE",
            &member,
            &amount.to_le_bytes(),
            &e.exit_commitment,
            &d.to_le_bytes(),
        ]);
        child.validate()?;
        bump(n, b"child")?;
        Ok(ChildChannel {
            custody: child,
            exit_commitment: e.exit_commitment,
            child_rights: [amount / 2, amount - amount / 2],
            external_capacity: VAULT_FLOOR + STATE_CARRIER,
        })
    })
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Reservation {
    pub epoch: Bytes32,
    pub sequence: u64,
    pub digest: Bytes32,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct SignerJournal {
    reservations: Vec<Reservation>,
}
impl SignerJournal {
    pub fn reserve(&mut self, epoch: Bytes32, sequence: u64, digest: Bytes32) -> ModelResult<()> {
        if let Some(old) = self
            .reservations
            .iter()
            .find(|r| r.epoch == epoch && r.sequence == sequence)
        {
            if old.digest != digest {
                return Err(ModelError::Equivocation);
            }
            return Ok(());
        }
        self.reservations.push(Reservation {
            epoch,
            sequence,
            digest,
        });
        Ok(())
    }
    pub fn durable_roundtrip(&self) -> Self {
        serde_json::from_slice(&serde_json::to_vec(self).unwrap()).unwrap()
    }
}
pub fn sign_certificate_journaled(
    c: &EpochContext,
    seq: u64,
    rights: Vec<FactoryRight>,
    ps: &[Party; 3],
    journals: &mut [SignerJournal; 3],
) -> ModelResult<Certificate> {
    let root = factory_right_sparse_root(&rights).map_err(|_| ModelError::InvalidRights)?;
    let digest = certificate_digest(c, seq, root);
    for j in journals.iter_mut() {
        j.reserve(c.epoch_id, seq, digest)?
    }
    sign_certificate(c, seq, rights, ps)
}
pub fn compact_proof(s: &State, member: Bytes32) -> FactoryCompactRightProof {
    let id = claim(member, 0).id;
    let snap = FactoryRightsSnapshot {
        chain_id: [60; 32],
        factory_id: [62; 32],
        update_number: s.canonical_revision,
        state_root: s.rights_root,
        rights: s.rights.clone(),
    };
    snap.validate().expect("canonical rights snapshot");
    let p = snap.proof(&id).expect("proof");
    verify_factory_right_compact_proof(s.rights_root, &p).expect("root membership");
    p
}
pub fn make_header(s: &State, ps: &[Party; 3]) -> [u8; 306] {
    let c = participant_commitment(ps);
    FactoryMultiAssetHeaderFields {
        chain_id: [60; 32],
        factory_id: [62; 32],
        update_number: s.canonical_revision,
        state_root: s.rights_root,
        participants_commitment: c,
        access_manifest_root: [64; 32],
        non_interference_digest: [65; 32],
        challenge_policy_commitment: s
            .epoch
            .as_ref()
            .map(|x| x.challenge_policy)
            .unwrap_or([63; 32]),
        content_root: s.custody.content_commitment(),
        outpoint_root: s.custody.vault_commitment(),
        vault_count: 1,
    }
    .encode()
    .unwrap()
}

pub fn sign_exact_transaction_approval(
    s: &State,
    transaction_hash: Bytes32,
    ps: &[Party; 3],
) -> ModelResult<ExactTransactionApproval> {
    let header_bytes = make_header(s, ps);
    let header = FactoryMultiAssetStateHeader::parse(&header_bytes)
        .map_err(|_| ModelError::InvalidCertificate)?;
    let digest = header
        .update_signing_digest(&transaction_hash)
        .map_err(|_| ModelError::InvalidCertificate)?;
    let signature_witness = encode_n_of_n(digest, ps);
    let signatures = morph_script_common::FactorySignatureWitness::parse(&signature_witness)
        .map_err(|_| ModelError::InvalidSignature)?;
    header
        .verify_update_signatures(&transaction_hash, &signatures)
        .map_err(|_| ModelError::InvalidSignature)?;
    Ok(ExactTransactionApproval {
        source_state: s.outpoint.clone(),
        source_revision: s.canonical_revision,
        header: header_bytes,
        transaction_hash,
        signature_witness,
    })
}

pub fn verify_exact_transaction_approval(
    s: &State,
    approval: &ExactTransactionApproval,
    ps: &[Party; 3],
) -> ModelResult<()> {
    if approval.source_state != s.outpoint
        || approval.source_revision != s.canonical_revision
        || approval.header != make_header(s, ps)
    {
        return Err(ModelError::WrongEpoch);
    }
    let header = FactoryMultiAssetStateHeader::parse(&approval.header)
        .map_err(|_| ModelError::InvalidCertificate)?;
    let signatures =
        morph_script_common::FactorySignatureWitness::parse(&approval.signature_witness)
            .map_err(|_| ModelError::InvalidSignature)?;
    header
        .verify_update_signatures(&approval.transaction_hash, &signatures)
        .map_err(|_| ModelError::InvalidSignature)
}
pub fn root_funding_authorization(
    s: &State,
    ps: &[Party; 3],
) -> ModelResult<RootFundingAuthorization> {
    let mut data = make_header(s, ps);
    data[68..76].fill(0);
    data[270..302].fill(0);
    let h =
        FactoryMultiAssetStateHeader::parse(&data).map_err(|_| ModelError::InvalidCertificate)?;
    let tx = [80; 32];
    let digest = h
        .root_funding_signing_digest(&tx)
        .map_err(|_| ModelError::InvalidCertificate)?;
    let signature_witness = encode_n_of_n(digest, ps);
    let signatures = morph_script_common::FactorySignatureWitness::parse(&signature_witness)
        .map_err(|_| ModelError::InvalidSignature)?;
    h.verify_root_signatures(&tx, &signatures)
        .map_err(|_| ModelError::InvalidSignature)?;
    Ok(RootFundingAuthorization {
        transaction_hash: tx,
        header: data,
        signature_witness,
    })
}

pub fn verify_root_funding_authorization(
    s: &State,
    authorization: &RootFundingAuthorization,
    ps: &[Party; 3],
) -> ModelResult<()> {
    let mut expected = make_header(s, ps);
    expected[68..76].fill(0);
    expected[270..302].fill(0);
    if authorization.header != expected {
        return Err(ModelError::WrongEpoch);
    }
    let header = FactoryMultiAssetStateHeader::parse(&authorization.header)
        .map_err(|_| ModelError::InvalidCertificate)?;
    let signatures =
        morph_script_common::FactorySignatureWitness::parse(&authorization.signature_witness)
            .map_err(|_| ModelError::InvalidSignature)?;
    header
        .verify_root_signatures(&authorization.transaction_hash, &signatures)
        .map_err(|_| ModelError::InvalidSignature)
}

pub fn open_initial_epoch_from_root_funding(
    s: &mut State,
    authorization: &RootFundingAuthorization,
    fee: FeeInput,
    ps: &[Party; 3],
) -> ModelResult<()> {
    atomic(s, |n| {
        fee.require()?;
        if n.phase != Phase::Resolved
            || n.epoch.is_some()
            || n.epoch_serial != 0
            || n.canonical_revision != 1
        {
            return Err(ModelError::WrongPhase);
        }
        verify_root_funding_authorization(n, authorization, ps)?;
        let context = proposed_epoch_context(n, ps)?;
        n.epoch_serial = context.serial;
        n.epoch = Some(context.clone());
        n.phase = Phase::Open;
        n.selected_sequence = 0;
        n.opening_fallback = n.rights.clone();
        bump(n, &context.epoch_id)?;
        Ok(())
    })
}

pub fn root_funding_authenticates_initial(s: &State, ps: &[Party; 3]) -> bool {
    root_funding_authorization(s, ps)
        .and_then(|authorization| verify_root_funding_authorization(s, &authorization, ps))
        .is_ok()
}
pub fn increment_revision_for_overflow(s: &mut State) {
    s.canonical_revision = u64::MAX
}
pub fn child_touch(
    s: &State,
    member: Bytes32,
    amount: u128,
    e: &ChildEvidence,
    party: &Party,
) -> ModelResult<TouchAuthorization> {
    let intent = verify_child(s, member, amount, e)?;
    Ok(sign_touch(
        s,
        b"reduced-child",
        member,
        amount,
        intent,
        party,
    ))
}
pub fn first_resolved_scenario(ps: &[Party; 3]) -> (State, EpochContext) {
    let mut s = initial_state(ps);
    let ctx = proposed_epoch_context(&s, ps).unwrap();
    let sig = sign_opening(&s, &ctx, ps);
    open_epoch(&mut s, ctx.clone(), &sig, FEE_OK, ps).unwrap();
    let mut journals: [SignerJournal; 3] = std::array::from_fn(|_| SignerJournal::default());
    for (seq, qty, height) in [
        (1u64, [3500u128, 2500, 3000], 5u64),
        (2, [2500, 3500, 3000], 9),
        (3, [2000, 4000, 3000], 12),
    ] {
        let c = sign_certificate_journaled(
            &ctx,
            seq,
            allocation(qty.map(|n| n * CKB)),
            ps,
            &mut journals,
        )
        .unwrap();
        publish(&mut s, &c, height, FEE_OK).unwrap();
    }
    let due = s.maturity_height.unwrap();
    mature(&mut s, due, FEE_OK).unwrap();
    (s, ctx)
}
pub fn withdraw_alice_2k(s: &mut State, ps: &[Party; 3]) -> ModelResult<FactoryCompactRightProof> {
    let p = compact_proof(s, ALICE);
    let lock = [88; 32];
    let auth = sign_touch(s, b"reduced-release", ALICE, 2000 * CKB, lock, &ps[0]);
    withdraw(s, ALICE, 2000 * CKB, lock, &p, &auth, FEE_OK, ps)?;
    Ok(p)
}
pub fn materialise_bob_1k(
    s: &mut State,
    ps: &[Party; 3],
) -> ModelResult<(ChildChannel, FactoryCompactRightProof)> {
    let proof = compact_proof(s, BOB);
    let cp = child_parties();
    let exit = [90; 32];
    let e = make_child_evidence(s, BOB, 1000 * CKB, exit, cp);
    let auth = child_touch(s, BOB, 1000 * CKB, &e, &ps[1])?;
    let child = create_child(s, BOB, 1000 * CKB, &proof, &e, &auth, FEE_OK, ps)?;
    Ok((child, proof))
}
pub fn root_header_is_306_bytes(s: &State, ps: &[Party; 3]) -> bool {
    let h = make_header(s, ps);
    FactoryMultiAssetStateHeader::parse(&h)
        .map(|v| v.as_bytes().len() == 306)
        .unwrap_or(false)
}
pub fn custody_digest(manifest: &MultiAssetManifest, points: &[MultiAssetOutPoint]) -> Bytes32 {
    multi_asset_outpoint_commitment(manifest, points).unwrap()
}
pub fn verify_proof(root: Bytes32, p: &FactoryCompactRightProof) -> bool {
    verify_factory_right_compact_proof(root, p).is_ok()
}
pub fn certificate_with_root(
    c: &EpochContext,
    sequence: u64,
    rights: Vec<FactoryRight>,
    root: Bytes32,
    ps: &[Party; 3],
) -> Certificate {
    let witness = encode_n_of_n(certificate_digest(c, sequence, root), ps);
    Certificate {
        epoch_id: c.epoch_id,
        sequence,
        rights,
        root,
        signature_witness: witness,
    }
}
pub fn verify_certificate_signatures_only(
    cert: &Certificate,
    c: &EpochContext,
    members: &[Bytes32; 3],
) -> ModelResult<()> {
    verify_n_of_n(
        certificate_digest(c, cert.sequence, cert.root),
        &cert.signature_witness,
        members,
        c.participants_commitment,
    )
}
pub fn certificate_for(
    ctx: &EpochContext,
    seq: u64,
    rights: Vec<FactoryRight>,
    ps: &[Party; 3],
) -> Certificate {
    sign_certificate(ctx, seq, rights, ps).unwrap()
}
