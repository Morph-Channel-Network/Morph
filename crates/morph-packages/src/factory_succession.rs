//! Exact public departure terms and role-separated receipts.
use anyhow::{Result, ensure};
use ckb_types::{packed, prelude::*};
use morph_core::{
    FactoryParticipantSignature, FactorySuccessionFee, FactorySuccessionPlan,
    FactorySuccessionRequest,
};
use morph_script_common::factory_multi_asset::FactorySuccessionRole;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    canonical_fields::{decimal_u64, hash},
    factory_context::FactoryPreparationContext,
    factory_packets::{
        FactoryDisputeReceipt, FactoryMemberTerms, FactoryRightTerms, StoredFactoryPoint,
    },
    multi_asset_packages::{
        StoredMultiAssetCellDep, canonical_hex, decode_dependency_records, decode_hex,
    },
    persistence::required_option,
};

pub const SUCCESSION_DRAFT_SCHEMA: &str = "morph.factory_succession_draft.v1";
pub const SUCCESSION_BUNDLE_SCHEMA: &str = "morph.factory_succession_bundle.v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FactorySuccessionDraft {
    pub schema: String,
    pub source: FactoryPreparationContext,
    pub departing: String,
    #[serde(deserialize_with = "required_option")]
    pub payout_lock_hex: Option<String>,
    pub fee_out_point: StoredFactoryPoint,
    pub fee_input_capacity: String,
    pub fee_lock_hex: String,
    pub fee: String,
    pub cell_deps: Vec<StoredMultiAssetCellDep>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FactorySuccessionBundle {
    pub schema: String,
    pub draft: FactorySuccessionDraft,
    pub retirement: Vec<FactoryDisputeReceipt>,
    pub recovery: Vec<FactoryDisputeReceipt>,
}

impl FactorySuccessionBundle {
    pub fn authorize(&self) -> Result<(FactorySuccessionPlan, packed::Transaction)> {
        ensure!(
            self.schema == SUCCESSION_BUNDLE_SCHEMA,
            "unsupported Factory succession bundle"
        );
        let plan = self.draft.plan()?;
        let retirement =
            succession_receipts(&plan, FactorySuccessionRole::Retirement, &self.retirement)?;
        let recovery = succession_receipts(&plan, FactorySuccessionRole::Recovery, &self.recovery)?;
        let transaction = plan.authorize(&retirement, &recovery)?.data();
        Ok((plan, transaction))
    }

    /// Authenticate the exact protocol body and witnesses. The extra wallet
    /// witness is authenticated by consensus when the transaction commits.
    pub fn verify_transaction(
        &self,
        transaction: &packed::Transaction,
    ) -> Result<FactorySuccessionPlan> {
        let (plan, expected) = self.authorize()?;
        ensure!(
            transaction.raw().as_slice() == expected.raw().as_slice()
                && transaction
                    .witnesses()
                    .get(0)
                    .as_ref()
                    .map(Entity::as_slice)
                    == expected.witnesses().get(0).as_ref().map(Entity::as_slice),
            "Factory succession transaction differs from its complete authority"
        );
        Ok(plan)
    }
}

impl FactorySuccessionDraft {
    pub fn plan(&self) -> Result<FactorySuccessionPlan> {
        ensure!(
            self.schema == SUCCESSION_DRAFT_SCHEMA,
            "unsupported Factory succession draft"
        );
        let (source, members, rights) = self.source.decode()?;
        let payout = self.payout_lock_hex.as_deref().map(script).transpose()?;
        Ok(FactorySuccessionRequest {
            source: &source,
            members: &members,
            rights: &rights,
            departing: hash(&self.departing)?,
            payout,
            fee: FactorySuccessionFee {
                outpoint: self.fee_out_point.decode()?,
                capacity: decimal_u64(&self.fee_input_capacity)?,
                lock: script(&self.fee_lock_hex)?,
                fee: decimal_u64(&self.fee)?,
            },
            cell_deps: decode_dependency_records(&self.cell_deps)?,
        }
        .prepare()?)
    }

    pub fn inspect(&self) -> Result<Value> {
        let plan = self.plan()?;
        let (source, _, _) = self.source.decode()?;
        let (active, _) = plan.activation()?;
        let successor =
            morph_script_common::factory_multi_asset::FactoryMultiAssetStateHeader::parse(&active)
                .map_err(morph_core::MultiAssetError::from)?;
        Ok(json!({
            "schema":"morph.factory_succession_review.v1",
            "factory_id":canonical_hex(source.state()?.factory_id()),
            "successor_factory_id":canonical_hex(successor.factory_id()),
            "transaction_hash":canonical_hex(plan.transaction().hash().as_slice()),
            "departing":self.departing,
            "survivors":plan.survivors().iter().map(FactoryMemberTerms::from_core).collect::<Vec<_>>(),
            "rights":plan.survivor_rights().iter().map(FactoryRightTerms::from_core).collect::<Vec<_>>(),
            "fee":self.fee,
            "retirement_digest":canonical_hex(&plan.digest(FactorySuccessionRole::Retirement)),
            "recovery_digest":canonical_hex(&plan.digest(FactorySuccessionRole::Recovery)),
        }))
    }
}

fn script(value: &str) -> Result<packed::Script> {
    Ok(packed::Script::from_slice(&decode_hex(value, 512)?)?)
}

pub fn succession_receipts(
    plan: &FactorySuccessionPlan,
    role: FactorySuccessionRole,
    receipts: &[FactoryDisputeReceipt],
) -> Result<Vec<FactoryParticipantSignature>> {
    let expected = plan.digest(role);
    receipts
        .iter()
        .map(|receipt| {
            let (digest, signature) = receipt.decode()?;
            ensure!(
                digest == expected,
                "receipt belongs to another Factory succession role or body"
            );
            Ok(signature)
        })
        .collect()
}
