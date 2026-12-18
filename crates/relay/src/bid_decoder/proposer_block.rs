//! A proposer's own block: a Gloas submission in the mergeable wrapper, signed by the delegate
//! the slot's proposer named in its preferences. It is checked here, before both the auctioneer
//! and the merging tile read the submission, so the two agree on it.

use std::sync::Arc;

use alloy_primitives::{B256, keccak256};
use helix_common::{local_cache::LocalCache, proposer_delegation::DelegationError};
use helix_types::{BlockMergingDataV2, BlockValidationError, GloasBidSubmission, OrderV2, Slot};

use crate::api::builder::error::BuilderApiError;

/// Checks the block and accepts it as its slot's one proposer block. The decoder has checked
/// its merging data's shape and the builder's signature.
pub(super) fn accept_proposer_block(
    cache: &LocalCache,
    submission: &GloasBidSubmission,
    merging_data: &BlockMergingDataV2,
    bid_slot: u64,
) -> Result<(), BuilderApiError> {
    let trace = submission.bid_trace();
    let slot = Slot::new(bid_slot);
    if trace.slot != bid_slot {
        return Err(BlockValidationError::SubmissionForWrongSlot {
            expected: slot,
            got: Slot::new(trace.slot),
        }
        .into());
    }
    if !cache.proposer_delegations.is_delegate(
        bid_slot,
        &trace.proposer_pubkey,
        &trace.builder_pubkey,
    ) {
        return Err(DelegationError::NotDelegated.into());
    }
    // The beacon schedule, as on the preferences route that stored the delegation. The duty feed
    // has the slot only once the proposer's preferences were gossiped.
    let proposer = cache.proposer_pubkey(slot).ok_or(BuilderApiError::ProposerDutyNotFound)?;
    if proposer != trace.proposer_pubkey {
        return Err(BuilderApiError::ProposerBlock("the block names another proposer"));
    }
    // Gloas proposers never register, so only the gossiped preferences carry a fee recipient
    let fee_recipient = cache
        .fee_recipient(slot, &proposer)
        .ok_or(BuilderApiError::ProposerBlock("no fee recipient for the slot yet"))?;
    // Pays the contributor share to the proposer, not to whoever relayed the block
    if merging_data.builder_address != fee_recipient {
        return Err(BuilderApiError::ProposerBlock(
            "builder_address is not the proposer's fee recipient",
        ));
    }
    if !trace.value.is_zero() {
        return Err(BuilderApiError::ProposerBlock("the block's value is not 0"));
    }
    submission.check_trace()?;
    cache.proposer_delegations.accept_block(
        bid_slot,
        &trace.proposer_pubkey,
        &trace.builder_pubkey,
        required_txs(submission, merging_data),
    )?;
    Ok(())
}

/// The txs `merge=must` requires: the block's `Tx` orders. The decoder admits only those and
/// droppable single-tx bundles, which convert to orders with per-tx codes instead of
/// `ALL_REVERT`.
fn required_txs(submission: &GloasBidSubmission, merging_data: &BlockMergingDataV2) -> Arc<[B256]> {
    let txs: Vec<&[u8]> = submission.transactions().collect();
    merging_data
        .orders
        .iter()
        .filter(|order| order.flags & OrderV2::ALL_REVERT != 0)
        .filter_map(|order| txs.get(usize::from(order.start)))
        .map(keccak256)
        .collect()
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{Address, U256};
    use helix_common::{
        ProposerDuty, api::builder_api::BuilderGetValidatorsResponseEntry,
        proposer_delegation::MergePolicy,
    };
    use helix_types::{
        BlockMergingData, BlsPublicKeyBytes, BundleOrder, Order, SignedBidSubmissionGloas,
        TransactionOrder, TxIndices,
    };
    use http::StatusCode;

    use super::*;
    use crate::block_merging::contribution::{
        test_gloas_submission as submission, test_proposer_block as fixture,
    };

    /// A cache where the beacon schedule names `proposer` for the fixture's slot, the duty feed
    /// carries its fee recipient and, with `delegate`, a delegation to it
    fn cache(
        signed: &SignedBidSubmissionGloas,
        proposer: BlsPublicKeyBytes,
        delegate: Option<BlsPublicKeyBytes>,
    ) -> LocalCache {
        let cache = scheduled_only(signed, proposer, delegate);
        feed(&cache, signed, proposer);
        cache
    }

    /// Puts the fixture's fee recipient in the duty feed under `proposer`
    fn feed(cache: &LocalCache, signed: &SignedBidSubmissionGloas, proposer: BlsPublicKeyBytes) {
        let mut entry = BuilderGetValidatorsResponseEntry {
            slot: Slot::new(signed.message.trace.slot),
            ..Default::default()
        };
        let registration = &mut entry.entry.registration.message;
        registration.pubkey = proposer;
        registration.fee_recipient = signed.execution_payload.fee_recipient;
        cache.update_proposer_duties(vec![entry]);
    }

    /// As `cache`, before the proposer's preferences were gossiped: the beacon schedule has the
    /// slot and the duty feed builders poll does not
    fn scheduled_only(
        signed: &SignedBidSubmissionGloas,
        proposer: BlsPublicKeyBytes,
        delegate: Option<BlsPublicKeyBytes>,
    ) -> LocalCache {
        let slot = signed.message.trace.slot;
        let cache = LocalCache::new();
        cache.update_proposer_schedule(vec![ProposerDuty {
            pubkey: proposer,
            validator_index: 0,
            slot: Slot::new(slot),
        }]);
        if let Some(delegate) = delegate {
            cache
                .proposer_delegations
                .store(slot, signed.message.trace.proposer_pubkey, delegate, MergePolicy::Must)
                .unwrap();
        }
        cache
    }

    fn all_required(submission: &GloasBidSubmission) -> BlockMergingDataV2 {
        BlockMergingDataV2 {
            allow_appending: false,
            ..BlockMergingDataV2::allow_all(submission.fee_recipient(), submission.num_txs())
        }
    }

    #[test]
    fn the_fence_accepts_one_delegated_block_per_slot() {
        let signed = fixture();
        let trace = &signed.message.trace;
        let (slot, proposer, k) = (trace.slot, trace.proposer_pubkey, trace.builder_pubkey);
        let block = submission(&signed);
        let cache = cache(&signed, proposer, Some(k));

        accept_proposer_block(&cache, &block, &all_required(&block), slot).unwrap();
        let required = cache.proposer_delegations.get(slot, &proposer).and_then(|d| d.required);
        assert_eq!(required.map(|r| r.len()), Some(block.num_txs()));

        let err = accept_proposer_block(&cache, &block, &all_required(&block), slot)
            .expect_err("one block per slot");
        assert!(matches!(
            err,
            BuilderApiError::ProposerDelegation(DelegationError::AlreadyAccepted)
        ));
        assert_eq!(err.http_status(), StatusCode::CONFLICT);
    }

    #[test]
    fn the_fence_refuses_a_block_it_cannot_tie_to_the_slots_proposer() {
        let base = fixture();
        let trace = &base.message.trace;
        let (slot, proposer, k) = (trace.slot, trace.proposer_pubkey, trace.builder_pubkey);
        type Edit = fn(&mut SignedBidSubmissionGloas, &mut BlockMergingDataV2, &mut u64);
        let cases: [(&str, Option<BlsPublicKeyBytes>, BlsPublicKeyBytes, Edit); 6] = [
            ("wrong slot", Some(k), proposer, |_, _, bid_slot| *bid_slot += 1),
            ("not the delegate", None, proposer, |_, _, _| {}),
            ("names another proposer", Some(k), BlsPublicKeyBytes::repeat_byte(3), |_, _, _| {}),
            ("not the proposer's fee recipient", Some(k), proposer, |_, merging, _| {
                merging.builder_address = Address::repeat_byte(1)
            }),
            ("value is not 0", Some(k), proposer, |signed, _, _| {
                signed.message.trace.value = U256::from(1)
            }),
            ("gas used mismatch", Some(k), proposer, |signed, _, _| {
                signed.message.trace.gas_used += 1
            }),
        ];
        // Each case is named by the words of the check that must refuse it
        for (name, delegate, scheduled, edit) in cases {
            let mut signed = base.clone();
            let mut merging = all_required(&submission(&signed));
            let mut bid_slot = slot;
            edit(&mut signed, &mut merging, &mut bid_slot);
            let cache = cache(&base, scheduled, delegate);

            let err = accept_proposer_block(&cache, &submission(&signed), &merging, bid_slot)
                .expect_err(name);
            assert!(err.to_string().contains(name), "{name}: {err}");
            assert_eq!(err.http_status(), StatusCode::BAD_REQUEST, "{name}: {err}");
            let accepted = cache.proposer_delegations.get(slot, &proposer).and_then(|d| d.required);
            assert!(accepted.is_none(), "{name}: nothing is accepted");
        }
    }

    #[test]
    fn the_fence_takes_the_proposer_from_the_beacon_schedule() {
        let signed = fixture();
        let trace = &signed.message.trace;
        let (slot, proposer, k) = (trace.slot, trace.proposer_pubkey, trace.builder_pubkey);
        let block = submission(&signed);
        let cache = scheduled_only(&signed, proposer, Some(k));

        // The preferences route admitted this proposer from the schedule; the block is refused
        // only for the fee recipient the feed has not carried yet
        let err = accept_proposer_block(&cache, &block, &all_required(&block), slot)
            .expect_err("no fee recipient yet");
        assert!(err.to_string().contains("no fee recipient"), "{err}");
        assert!(cache.proposer_delegations.get(slot, &proposer).and_then(|d| d.required).is_none());

        // The feed's proposer does not override the schedule's
        let cache = scheduled_only(&signed, BlsPublicKeyBytes::repeat_byte(3), Some(k));
        feed(&cache, &signed, proposer);
        let err = accept_proposer_block(&cache, &block, &all_required(&block), slot)
            .expect_err("the schedule names another proposer");
        assert!(err.to_string().contains("names another proposer"), "{err}");
    }

    #[test]
    fn droppable_txs_are_not_required() {
        let submission = submission(&fixture());
        let num_txs = submission.num_txs();
        let merge_orders = (0..num_txs)
            .map(|index| match index {
                1 | 4 => Order::Bundle(BundleOrder {
                    txs: TxIndices::from_slice(&[index]),
                    reverting_txs: TxIndices::new(),
                    dropping_txs: TxIndices::from_slice(&[0]),
                }),
                _ => Order::Tx(TransactionOrder { index, can_revert: true }),
            })
            .collect();
        let merging_data: BlockMergingDataV2 = BlockMergingData {
            allow_appending: false,
            builder_address: submission.fee_recipient(),
            merge_orders,
        }
        .into();

        let expected: Vec<B256> = submission
            .transactions()
            .enumerate()
            .filter(|(index, _)| !matches!(index, 1 | 4))
            .map(|(_, tx)| keccak256(tx))
            .collect();
        assert_eq!(required_txs(&submission, &merging_data).as_ref(), expected.as_slice());
    }
}
