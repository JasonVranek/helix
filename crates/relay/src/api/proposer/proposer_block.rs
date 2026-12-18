//! How much of the proposer's own block a bid holds, and whether `merge=must` lets it be served.
//! The policy is the stricter of the one stored with the slot's delegation and the one in the
//! bid request's own auth, so a proposer whose preferences never arrived still gets `must`. A
//! served bid carries the report, signed with the relay's key, as its `merge` entry.

use alloy_primitives::{B256, keccak256};
use helix_common::proposer_delegation::{MergePolicy, ProposerDelegations};
use helix_types::{
    BidEntries, BidEntry, BidEntryKey, BidEntryValue, BlsKeypair, BlsPublicKeyBytes,
    GloasBidSubmission,
};
use rustc_hash::FxHashSet;
use serde::Serialize;
use tracing::info;

use crate::auctioneer::types::ServedGloasBid;

#[derive(Debug, PartialEq, Eq)]
pub(super) struct ProposerBlockReport {
    pub policy: MergePolicy,
    /// `None` when no proposer block was accepted for the slot
    pub required_txs: Option<usize>,
    pub missing_txs: Option<usize>,
}

impl ProposerBlockReport {
    /// `merge=must` serves only a bid holding every required tx of an accepted block
    pub fn servable(&self) -> bool {
        self.policy == MergePolicy::May || self.missing_txs == Some(0)
    }

    /// The report as the `merge` entry of the bid with `block_hash`, signed by the relay
    pub fn sign(
        &self,
        slot: u64,
        proposer: &BlsPublicKeyBytes,
        block_hash: B256,
        relay: &BlsKeypair,
    ) -> BidEntries {
        #[derive(Serialize)]
        struct Value {
            policy: &'static str,
            required_txs: Option<usize>,
            missing_txs: Option<usize>,
        }
        let policy = match self.policy {
            MergePolicy::May => "may",
            MergePolicy::Must => "must",
        };
        let value =
            Value { policy, required_txs: self.required_txs, missing_txs: self.missing_txs };
        let value = serde_json::to_vec(&value).expect("a struct of strings and numbers");
        let entry = BidEntry {
            slot,
            proposer_pubkey: *proposer,
            block_hash,
            key: BidEntryKey(b"merge".to_vec().into()),
            value: BidEntryValue(value.into()),
        };
        BidEntries::new(vec![entry.sign(relay)]).expect("one entry is under the cap")
    }
}

/// The proposer block report for `bid`, logged, if the slot has a `merge` policy
pub(super) fn merge_report(
    delegations: &ProposerDelegations,
    slot: u64,
    proposer: &BlsPublicKeyBytes,
    requested: Option<MergePolicy>,
    bid: &ServedGloasBid,
) -> Option<ProposerBlockReport> {
    let report = proposer_block_report(delegations, slot, proposer, requested, &bid.submission)?;
    info!(
        policy = ?report.policy,
        block_hash = %bid.trace.block_hash,
        builder_pubkey = %bid.trace.builder_pubkey,
        served_txs = bid.submission.num_txs(),
        required_txs = report.required_txs,
        missing_txs = report.missing_txs,
        "proposer block report"
    );
    Some(report)
}

fn proposer_block_report(
    delegations: &ProposerDelegations,
    slot: u64,
    proposer: &BlsPublicKeyBytes,
    requested: Option<MergePolicy>,
    served: &GloasBidSubmission,
) -> Option<ProposerBlockReport> {
    let stored = delegations.get(slot, proposer);
    let policy = stored.as_ref().map(|delegation| delegation.policy).max(requested)?;
    let required = stored.and_then(|delegation| delegation.required);
    let missing_txs = required.as_ref().map(|required| {
        let served: FxHashSet<B256> = served.transactions().map(keccak256).collect();
        required.iter().filter(|tx| !served.contains(*tx)).count()
    });
    Some(ProposerBlockReport {
        policy,
        required_txs: required.map(|required| required.len()),
        missing_txs,
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::block_merging::contribution::{test_gloas_submission, test_proposer_block};

    fn served() -> GloasBidSubmission {
        test_gloas_submission(&test_proposer_block())
    }

    /// Commit-Boost's fixture is this report, signed for slot 7 with relay key `[2; 32]`, so
    /// helix's entries verify there
    #[test]
    fn signs_the_report_as_commit_boost_reads_it() {
        use base64::{Engine, prelude::BASE64_STANDARD};
        use helix_types::BlsSecretKey;
        use ssz::Encode;

        let key = |byte| BlsSecretKey::deserialize(&[byte; 32]).unwrap();
        let relay = BlsKeypair::from_components(key(2).public_key(), key(2));
        let proposer = BlsPublicKeyBytes::from(key(1).public_key().serialize());
        let report = ProposerBlockReport {
            policy: MergePolicy::Must,
            required_txs: Some(14),
            missing_txs: Some(0),
        };
        let entries = report.sign(7, &proposer, B256::repeat_byte(0xab), &relay);
        let fixture = include_str!("testdata/bid-entries.b64").trim();
        assert_eq!(BASE64_STANDARD.encode(entries.as_ssz_bytes()), fixture);
    }

    #[test]
    fn must_serves_only_a_bid_holding_every_required_tx() {
        let served = served();
        let held: Vec<B256> = served.transactions().take(3).map(keccak256).collect();
        let (slot, proposer, k) =
            (7, BlsPublicKeyBytes::repeat_byte(1), BlsPublicKeyBytes::repeat_byte(2));
        let report = |delegations: &ProposerDelegations, requested| {
            proposer_block_report(delegations, slot, &proposer, requested, &served)
        };

        let none = ProposerDelegations::default();
        assert_eq!(report(&none, None), None, "no policy, no report");
        let floor = report(&none, Some(MergePolicy::Must)).expect("the request's must");
        assert!(!floor.servable(), "must with no accepted block");

        let delegations = ProposerDelegations::default();
        delegations.store(slot, proposer, k, MergePolicy::Must).unwrap();
        let mut required = held.clone();
        required.push(B256::repeat_byte(9));
        delegations.accept_block(slot, &proposer, &k, required.into()).unwrap();
        let missing = report(&delegations, Some(MergePolicy::May)).expect("stored must");
        assert_eq!(missing.policy, MergePolicy::Must, "the stricter policy wins");
        assert_eq!((missing.required_txs, missing.missing_txs), (Some(4), Some(1)));
        assert!(!missing.servable());

        let delegations = ProposerDelegations::default();
        delegations.store(slot, proposer, k, MergePolicy::Must).unwrap();
        delegations.accept_block(slot, &proposer, &k, Arc::from(held)).unwrap();
        assert!(report(&delegations, None).expect("stored must").servable());

        let delegations = ProposerDelegations::default();
        delegations.store(slot, proposer, k, MergePolicy::May).unwrap();
        assert!(report(&delegations, None).expect("stored may").servable(), "may never refuses");
    }
}
