//! A proposer's own block offered to the merging builder: the builder API's Gloas submission of
//! the beacon node's local build, merged like a contributing builder's block with one order per
//! transaction, each allowed to revert. The proposer's sidecar signs it as a builder would, with
//! the delegate key its request auth names, and with value 0 so it cannot pass for a bid.

use alloy_primitives::{B256, keccak256};
use flux::timing::Nanos;
use helix_types::{
    BlockMergingDataV2, BlsPublicKeyBytes, GloasBidSubmission, SignedBidSubmission,
    SignedBidSubmissionGloas,
};
use ssz::Encode;

pub const MAX_CONTRIBUTION_BYTES: usize = 4 << 20;

pub struct ProposerContribution {
    pub slot: u64,
    pub submission: SignedBidSubmission,
    pub merging: BlockMergingDataV2,
    pub tx_hashes: Vec<B256>,
    pub received_ns: u64,
}

impl ProposerContribution {
    /// Decodes `body`, a JSON Gloas submission for `slot` naming `proposer`, signed with the
    /// builder domain by `delegate`, the key the proposer's auth delegates to
    pub fn decode(
        body: &[u8],
        slot: u64,
        proposer: &BlsPublicKeyBytes,
        delegate: &BlsPublicKeyBytes,
        builder_domain: B256,
    ) -> Result<Self, &'static str> {
        if body.len() > MAX_CONTRIBUTION_BYTES {
            return Err("the block is too large");
        }
        let not_gloas = "the block is not a Gloas submission";
        let signed: SignedBidSubmissionGloas =
            serde_json::from_slice(body).map_err(|_| not_gloas)?;
        let submission = GloasBidSubmission::from_ssz_bytes(signed.as_ssz_bytes().into())
            .map_err(|_| not_gloas)?;
        let trace = submission.bid_trace();
        if trace.slot != slot {
            return Err("the block is for another slot");
        }
        if trace.proposer_pubkey != *proposer {
            return Err("the block names another proposer");
        }
        if trace.builder_pubkey != *delegate {
            return Err("the block's builder is not the auth's delegate");
        }
        if !trace.value.is_zero() {
            return Err("the block's value is not 0");
        }
        submission.check_trace().map_err(|_| "the block's trace disagrees with its payload")?;
        submission
            .verify_signature(builder_domain)
            .map_err(|_| "the block is not signed by the auth's delegate")?;
        let tx_hashes: Vec<B256> = submission.transactions().map(keccak256).collect();
        let merging = BlockMergingDataV2 {
            allow_appending: false,
            ..BlockMergingDataV2::allow_all(submission.fee_recipient(), tx_hashes.len())
        };
        Ok(Self {
            slot,
            submission: SignedBidSubmission::Gloas(submission),
            merging,
            tx_hashes,
            received_ns: Nanos::now().0,
        })
    }
}

/// Commit-Boost's merge fixture: the IL Boost module's vector, Prysm's local block for slot 7,
/// signed on the merge devnet's chain by the key with secret `[1; 32]`
#[cfg(test)]
const VECTOR: &[u8] = include_bytes!("testdata/contribution.json");
#[cfg(test)]
const PROPOSER: &str = "0x84d08d58c31bcd3cddf93e13d6f50203897384afa34644bff1135efe8e01c81c6a91ca6c234bb1e51ca32e41b828aaf9";
#[cfg(test)]
const DELEGATE: &str = "0xaa1a1c26055a329817a5759d877a2795f9499b97d6056edde0eea39512f24e8bc874b4471f0501127abb1ea0d9f68ac1";

/// The builder domain on the merge devnet, genesis fork version 0x10000038
#[cfg(test)]
pub(crate) fn devnet_builder_domain() -> B256 {
    let mut spec = helix_types::ChainSpec::mainnet();
    spec.genesis_fork_version = [0x10, 0x00, 0x00, 0x38];
    spec.get_builder_application_domain()
}

/// The vector's block, held for `slot`
#[cfg(test)]
pub(crate) fn test_contribution(slot: u64) -> ProposerContribution {
    let (proposer, delegate) = (PROPOSER.parse().unwrap(), DELEGATE.parse().unwrap());
    let mut contribution =
        ProposerContribution::decode(VECTOR, 7, &proposer, &delegate, devnet_builder_domain())
            .unwrap();
    contribution.slot = slot;
    contribution
}

#[cfg(test)]
mod tests {
    use alloy_primitives::b256;
    use helix_types::{BlsSignatureBytes, OrderV2, gloas};
    use tree_hash::TreeHash;

    use super::*;

    fn proposer() -> BlsPublicKeyBytes {
        PROPOSER.parse().unwrap()
    }

    fn delegate() -> BlsPublicKeyBytes {
        DELEGATE.parse().unwrap()
    }

    #[test]
    fn decodes_the_modules_vector() {
        let c = test_contribution(7);
        assert_eq!(
            c.submission.block_hash(),
            &b256!("7593dad70e0ef2c50ff04f41b48dbe5cf5f3d9639c4721aaa6723cf360c7eff5")
        );
        assert_eq!(c.tx_hashes.len(), 14);
        assert!(!c.merging.allow_appending);
        assert_eq!(c.merging.orders.len(), 14);
        assert!(
            c.merging.orders.iter().enumerate().all(|(i, o)| o.start as usize == i &&
                o.len == 1 &&
                o.flags == OrderV2::ALL_REVERT)
        );
    }

    /// Commit-Boost's signature over a trace with a value that reads differently in either byte
    /// order, which the merge vector's zero cannot show
    #[test]
    fn verifies_commit_boosts_signature_over_a_valued_trace() {
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("testdata/valued-trace-signed.json")).unwrap();
        let message: helix_types::GloasBidTrace =
            serde_json::from_value(fixture["message"].clone()).unwrap();
        let signature: BlsSignatureBytes =
            serde_json::from_value(fixture["signature"].clone()).unwrap();
        assert_eq!(message.trace.value, alloy_primitives::U256::from(0x0102_0304_0506_0708_u64));
        let root = gloas::signing_root(message.tree_hash_root(), devnet_builder_domain());
        assert!(gloas::bls_verify(delegate().as_slice(), signature.as_slice(), root).is_ok());
    }

    #[test]
    fn refuses_a_block_the_auth_does_not_stand_behind() {
        let decode = |body: &[u8],
                      slot,
                      proposer: &BlsPublicKeyBytes,
                      delegate: &BlsPublicKeyBytes| {
            ProposerContribution::decode(body, slot, proposer, delegate, devnet_builder_domain())
                .err()
        };
        let edited = |pointer: &str, value: serde_json::Value| {
            let mut block: serde_json::Value = serde_json::from_slice(VECTOR).unwrap();
            *block.pointer_mut(pointer).unwrap() = value;
            serde_json::to_vec(&block).unwrap()
        };
        let (vector, other) = (VECTOR, BlsPublicKeyBytes::default());
        let cases: [(&str, Vec<u8>, u64, BlsPublicKeyBytes, BlsPublicKeyBytes); 8] = [
            ("the block is for another slot", vector.to_vec(), 8, proposer(), delegate()),
            ("the block names another proposer", vector.to_vec(), 7, other, delegate()),
            (
                "the block's builder is not the auth's delegate",
                vector.to_vec(),
                7,
                proposer(),
                other,
            ),
            (
                "the block's value is not 0",
                edited("/message/trace/value", "1".into()),
                7,
                proposer(),
                delegate(),
            ),
            (
                "the block's trace disagrees with its payload",
                edited("/message/trace/gas_used", "1".into()),
                7,
                proposer(),
                delegate(),
            ),
            (
                "the block is not signed by the auth's delegate",
                edited("/message/parent_block_root", B256::ZERO.to_string().into()),
                7,
                proposer(),
                delegate(),
            ),
            (
                "the block is not signed by the auth's delegate",
                edited("/signature", format!("0x{}", "11".repeat(96)).into()),
                7,
                proposer(),
                delegate(),
            ),
            ("the block is not a Gloas submission", b"{}".to_vec(), 7, proposer(), delegate()),
        ];
        for (expected, body, slot, proposer, delegate) in cases {
            assert_eq!(decode(&body, slot, &proposer, &delegate), Some(expected), "{expected}");
        }
    }
}
