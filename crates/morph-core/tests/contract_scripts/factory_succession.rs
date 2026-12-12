use super::*;
use morph_core::{
    FactoryCustody, FactoryDisputeProposal, FactoryParticipantKey, FactorySuccessionFee,
    FactorySuccessionRequest,
};

fn stored(tx: &TransactionView, index: u32) -> MultiAssetOutPoint {
    MultiAssetOutPoint {
        tx_hash: tx.hash().unpack(),
        index,
    }
}

struct Advance<'a> {
    previous: &'a TransactionView,
    fields: factory::FactoryMultiAssetHeaderFields,
    manifest: &'a MultiAssetManifest,
    vault: &'a MultiAssetOutPoint,
    kind: u16,
    since: u64,
    signatures: &'a [FactoryParticipantSignature],
}

impl Advance<'_> {
    fn build(self, vm: &mut Context) -> TransactionView {
        let vault_point = OutPoint::new(self.vault.tx_hash.pack(), self.vault.index);
        vm.complete_tx(
            TransactionBuilder::default()
                .cell_dep(CellDep::new_builder().out_point(vault_point).build())
                .input(CellInput::new(point(self.previous, 0), self.since))
                .output(self.previous.outputs().get(0).unwrap())
                .output_data(Bytes::from(self.fields.encode().unwrap().to_vec()).pack())
                .witness(fs_witness(
                    self.kind,
                    self.manifest,
                    std::slice::from_ref(self.vault),
                    self.signatures,
                ))
                .build(),
        )
    }
}

#[test]
#[ignore = "requires built RISC-V scripts"]
fn factory_voluntary_succession_preserves_custody_and_removes_the_old_signing_dependency() {
    let delay = relative_block_since(12).unwrap();
    let mut f = build_factory_profile_with_delay(0, true, 1, true, 3, false, Some(delay));
    let rights: Vec<_> = (1..=3)
        .map(|i| FactoryRight {
            id: FactoryRightId {
                participant: [i; 32],
                subchannel: [0; 32],
                kind: FactoryRightKind::ReserveClaim,
                asset_type: None,
            },
            quantity: 5_000_000_000,
        })
        .collect();
    let mut header = f.header;
    header.phase = factory::FactoryPhase::Challenging;
    header.update_number = 1;
    header.state_root = factory_right_sparse_root(&rights).unwrap();
    let raw = header.encode().unwrap();
    let digest = factory::FactoryMultiAssetStateHeader::parse(&raw)
        .unwrap()
        .dispute_vote_digest(&f.factory_type.calc_script_hash().unpack())
        .unwrap();
    let vault = &f.plan.source_outpoints[0];
    let vm = &mut f.template.context;
    let challenged = Advance {
        previous: &f.active,
        fields: header,
        manifest: &f.plan.source,
        vault,
        kind: factory::FACTORY_STATE_WITNESS_PUBLISH_VOTE,
        since: 0,
        signatures: &factory_auth(&digest, 3),
    }
    .build(vm);
    vm.verify_tx(&challenged, MAX_CYCLES).unwrap();
    materialise(vm, &challenged);
    header.phase = factory::FactoryPhase::Selected;
    let selected = Advance {
        previous: &challenged,
        fields: header,
        manifest: &f.plan.source,
        vault,
        kind: factory::FACTORY_STATE_WITNESS_SELECT,
        since: delay,
        signatures: &[],
    }
    .build(vm);
    vm.verify_tx(&selected, MAX_CYCLES).unwrap();
    materialise(vm, &selected);
    let source = FactoryCustody {
        header: header.encode().unwrap().to_vec(),
        state_out_point: stored(&selected, 0),
        manifest: f.plan.source.clone(),
        vault_outpoints: vec![vault.clone()],
        state_type: f.factory_type.as_slice().to_vec(),
        state_lock: f.factory_state_lock.as_slice().to_vec(),
        vault_lock: f.factory_vault_lock.as_slice().to_vec(),
        type_scripts: vec![],
        state_carrier_capacity: CELL_CAPACITY,
    };
    let keys: Vec<_> = factory_auth(&[0; 32], 3)
        .into_iter()
        .map(|s| FactoryParticipantKey {
            participant: s.participant,
            pubkey_sec1: s.pubkey_sec1,
        })
        .collect();
    let fee_lock = f.template.locks[0].clone();
    let fee_point = vm.create_cell(
        CellOutput::new_builder()
            .lock(fee_lock.clone())
            .capacity(CELL_CAPACITY)
            .build(),
        Bytes::new(),
    );
    let draft = |fee: u64| {
        FactorySuccessionRequest {
            source: &source,
            members: &keys,
            rights: &rights,
            departing: [1; 32],
            payout: Some(f.template.locks[1].clone()),
            fee: FactorySuccessionFee {
                outpoint: MultiAssetOutPoint {
                    tx_hash: fee_point.tx_hash().unpack(),
                    index: fee_point.index().unpack(),
                },
                capacity: CELL_CAPACITY,
                lock: fee_lock.clone(),
                fee,
            },
            cell_deps: f.materialisation.cell_deps().into_iter().collect(),
        }
        .prepare()
        .unwrap()
    };
    let plan = draft(5_000_000);
    assert_eq!(plan.survivors(), &keys[1..]);
    assert_eq!(plan.survivor_rights(), &rights[1..]);
    let retirement = factory_auth(&plan.digest(factory::FactorySuccessionRole::Retirement), 3);
    let recovery = factory_auth(&plan.digest(factory::FactorySuccessionRole::Recovery), 3);
    plan.verify_recovery(&recovery[1..]).unwrap();
    assert!(plan.authorize(&retirement[1..], &recovery[1..]).is_err());
    assert!(plan.authorize(&retirement, &retirement[1..]).is_err());
    assert!(
        draft(6_000_000)
            .authorize(&retirement, &recovery[1..])
            .is_err()
    );
    let bridge = plan.authorize(&retirement, &recovery[1..]).unwrap();
    let cycles = vm.verify_tx(&bridge, MAX_CYCLES).unwrap();
    eprintln!("voluntary Factory succession 3-to-2 used {cycles} CKB-VM cycles");
    let alternate = draft(6_000_000)
        .transaction()
        .as_advanced_builder()
        .set_witnesses(bridge.witnesses().into_iter().collect())
        .build();
    assert!(vm.verify_tx(&alternate, MAX_CYCLES).is_err());
    materialise(vm, &bridge);

    let (active_data, proof) = plan.activation().unwrap();
    let active = vm.complete_tx(
        TransactionBuilder::default()
            .cell_dep(CellDep::new_builder().out_point(point(&bridge, 1)).build())
            .input(CellInput::new(point(&bridge, 0), 0))
            .output(bridge.outputs().get(0).unwrap())
            .output_data(Bytes::from(active_data.clone()).pack())
            .witness(witness_with_input_type(Bytes::from(proof)).raw_data())
            .build(),
    );
    vm.verify_tx(&active, MAX_CYCLES).unwrap();
    materialise(vm, &active);
    let successor = plan.activated_custody(stored(&active, 0)).unwrap();
    assert_eq!(successor.header, active_data);
    let mut redistribute = plan.survivor_rights().to_vec();
    redistribute[0].quantity -= 1;
    redistribute[1].quantity += 1;
    let vote = FactoryDisputeProposal::prepare(
        &successor,
        plan.survivors(),
        &successor.state().unwrap(),
        plan.survivor_rights(),
        redistribute,
    )
    .unwrap();
    let next = vote.state().unwrap().fields();
    let digest = vote.signing_digest(&successor).unwrap();
    let valid = factory_auth(&digest, 3);
    let vault = stored(&bridge, 1);
    let propose = |vm: &mut Context, auth: &[FactoryParticipantSignature]| {
        Advance {
            previous: &active,
            fields: next,
            manifest: &successor.manifest,
            vault: &vault,
            kind: factory::FACTORY_STATE_WITNESS_PUBLISH_VOTE,
            since: 0,
            signatures: auth,
        }
        .build(vm)
    };
    let new_vote = propose(vm, &valid[1..]);
    vm.verify_tx(&new_vote, MAX_CYCLES).unwrap();
    let retired_roster = propose(vm, &valid);
    assert!(vm.verify_tx(&retired_roster, MAX_CYCLES).is_err());
}
