//! A proposer's own block, accepted by the decoder's fence. The merging tile holds it until its
//! slot starts there, and sends it again on reconnect and after a parent change.

use helix_types::{BlockMergingDataV2, SignedBidSubmission};

pub struct ProposerContribution {
    pub slot: u64,
    pub submission: SignedBidSubmission,
    pub merging: BlockMergingDataV2,
    pub received_ns: u64,
}

/// Commit-Boost's proposer block fixture, a Gloas block signed by its delegate
#[cfg(test)]
pub(crate) fn test_proposer_block() -> helix_types::SignedBidSubmissionGloas {
    serde_json::from_slice::<helix_types::SignedBidSubmissionGloasWithMergingData>(include_bytes!(
        "../../../types/src/testdata/proposer-block.json"
    ))
    .expect("the fixture is a mergeable Gloas submission")
    .submission
}

#[cfg(test)]
pub(crate) fn test_gloas_submission(
    signed: &helix_types::SignedBidSubmissionGloas,
) -> helix_types::GloasBidSubmission {
    use ssz::Encode;

    helix_types::GloasBidSubmission::from_ssz_bytes(signed.as_ssz_bytes().into())
        .expect("the fixture is a Gloas submission")
}

/// The fixture's block, every tx required, held for `slot`
#[cfg(test)]
pub(crate) fn test_contribution(slot: u64) -> ProposerContribution {
    let submission = test_gloas_submission(&test_proposer_block());
    let merging = BlockMergingDataV2 {
        allow_appending: false,
        ..BlockMergingDataV2::allow_all(submission.fee_recipient(), submission.num_txs())
    };
    ProposerContribution {
        slot,
        submission: SignedBidSubmission::Gloas(submission),
        merging,
        received_ns: 0,
    }
}
