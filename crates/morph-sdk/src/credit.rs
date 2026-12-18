//! Offline review of ordinary bilateral CKB allocations. This cannot prove
//! live funding, freshness, invoice attribution or final settlement.
use anyhow::{Result, ensure};
use morph_core::{MultiAssetRecoveryPackage, MultiAssetSettlementCapability, Phase, VaultAsset};
use morph_packages::multi_asset_packages::{StoredMultiAssetPackage, canonical_hex};
use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CkbAllocation {
    pub package_id: String,
    pub chain_id: String,
    pub participant_locks: [String; 2],
    pub refund_lock: String,
    /// Decimal shannons in lock order, excluding reserved capacity.
    pub business_ckb: [String; 2],
    pub reserves: [String; 2],
}

fn decode(package: &StoredMultiAssetPackage) -> Result<MultiAssetRecoveryPackage> {
    // The canonical recovery reader requires both signatures and validates
    // the complete state, witness, scripts, manifest and conservation.
    let p = package.recovery()?;
    ensure!(
        p.state.header.phase == Phase::Active
            && p.outpoints.len() == 1
            && p.state.vault_count == 1
            && p.settlement.capability == MultiAssetSettlementCapability::Ordinary
            && p.settlement.payouts.len() == 1
            && p.settlement.payouts[0].asset == VaultAsset::Ckb,
        "expected a bound, active, ordinary single CKB Vault"
    );
    Ok(p)
}

fn summary(p: &MultiAssetRecoveryPackage) -> Result<CkbAllocation> {
    let values = p.settlement.payouts[0].values;
    Ok(CkbAllocation {
        package_id: canonical_hex(&p.state.signing_digest()?),
        chain_id: canonical_hex(&p.state.header.chain_id),
        participant_locks: p
            .settlement
            .participant_lock_hashes
            .map(|lock| canonical_hex(&lock)),
        refund_lock: canonical_hex(&p.settlement.carrier_refund_lock_hash),
        business_ckb: values.map(|v| v.business_ckb.to_string()),
        reserves: values.map(|v| v.reserve.to_string()),
    })
}

/// Inspect one fully signed position without relying on aggregate Vault totals.
pub fn ckb_allocation(package: &StoredMultiAssetPackage) -> Result<CkbAllocation> {
    summary(&decode(package)?)
}

/// Require adjacent signed states and exactly one business CKB transfer.
/// The recipient is a script hash, independent of the order of signer keys.
/// Pin the prior package and assign the transition to one request before signing.
pub fn verify_ckb_credit(
    previous: &StoredMultiAssetPackage,
    current: &StoredMultiAssetPackage,
    recipient: [u8; 32],
    shannons: u64,
) -> Result<CkbAllocation> {
    let before = decode(previous)?;
    let after = decode(current)?;
    check_transfer(before, &after, recipient, shannons)?;
    summary(&after)
}

fn check_transfer(
    mut before: MultiAssetRecoveryPackage,
    after: &MultiAssetRecoveryPackage,
    recipient: [u8; 32],
    shannons: u64,
) -> Result<()> {
    ensure!(shannons > 0, "zero CKB credit");
    let locks = before.settlement.participant_lock_hashes;
    ensure!(
        locks[0] != locks[1] && locks.contains(&recipient),
        "ambiguous recipient"
    );
    let to = usize::from(locks[1] == recipient);
    let values = &mut before.settlement.payouts[0].values;
    let from = 1 - to;
    values[from].business_ckb = values[from]
        .business_ckb
        .checked_sub(shannons)
        .ok_or_else(|| anyhow::anyhow!("insufficient payer allocation"))?;
    values[to].business_ckb = values[to]
        .business_ckb
        .checked_add(shannons)
        .ok_or_else(|| anyhow::anyhow!("receiver allocation overflow"))?;
    ensure!(
        before.settlement == after.settlement,
        "unexpected CKB allocation"
    );
    // Core has already bound the new descriptor to the signed header.
    let h = &mut before.state.header;
    h.state_number = h
        .state_number
        .checked_add(1)
        .ok_or_else(|| anyhow::anyhow!("state number exhausted"))?;
    h.settlement_descriptor_commitment = after.state.header.settlement_descriptor_commitment;
    ensure!(
        before.state == after.state
            && before.state_carrier_capacity == after.state_carrier_capacity
            && before.scripts == after.scripts
            && before.manifest == after.manifest
            && before.outpoints == after.outpoints,
        "expected adjacent states of the same funding"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use morph_packages::multi_asset_packages::fixture_package;

    #[test]
    fn signed_token_fixture_and_invalid_signatures_cannot_prove_ckb() {
        let mut fixture = fixture_package().unwrap();
        assert!(fixture.recovery().is_ok());
        assert!(ckb_allocation(&fixture).is_err());
        fixture.signature_witness_hex.clear();
        assert!(fixture.recovery().is_err());
        assert!(verify_ckb_credit(&fixture, &fixture, [1; 32], 1).is_err());
    }

    #[test]
    fn only_the_agreed_allocation_and_counter_can_change() {
        // Unit-test the post-decode comparison independently of signatures.
        let mut base = fixture_package().unwrap().recovery().unwrap();
        base.settlement.payouts.truncate(1);
        base.settlement.payouts[0].asset = VaultAsset::Ckb;
        let [a, b] = base.settlement.participant_lock_hashes;
        base.settlement.payouts[0].values[0].business_ckb = 20;
        base.settlement.payouts[0].values[1].business_ckb = 40;
        for (to, lock) in [(0, a), (1, b)] {
            let mut next = base.clone();
            next.state.header.state_number += 1;
            next.settlement.payouts[0].values[to].business_ckb += 5;
            next.settlement.payouts[0].values[1 - to].business_ckb -= 5;
            let verify = |p: &MultiAssetRecoveryPackage| check_transfer(base.clone(), p, lock, 5);
            verify(&next).unwrap();
            assert!(check_transfer(base.clone(), &next, lock, 4).is_err());
            assert!(check_transfer(base.clone(), &next, lock, u64::MAX).is_err());
            assert!(check_transfer(base.clone(), &next, [9; 32], 5).is_err());
            assert!(check_transfer(base.clone(), &next, lock, 0).is_err());
            assert!(verify(&base).is_err());
            let mut changed = next.clone();
            changed.state.header.state_number += 1;
            assert!(verify(&changed).is_err());
            changed = next.clone();
            changed.state.header.funding_epoch += 1;
            assert!(verify(&changed).is_err());
            changed = next.clone();
            changed.settlement.carrier_refund_lock_hash[0] ^= 1;
            assert!(verify(&changed).is_err());
            changed = next.clone();
            changed.settlement.payouts[0].values[to].reserve += 1;
            assert!(verify(&changed).is_err());
            changed = next;
            changed.state_carrier_capacity += 1;
            assert!(verify(&changed).is_err());
        }
    }
}
