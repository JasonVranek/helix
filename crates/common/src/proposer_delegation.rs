//! The delegate key and `merge` policy a proposer's preferences name for a slot, and the block
//! that delegate signed once it is accepted. Shared by the preferences route, the decoder tiles
//! and the get-bid route.

use std::sync::Arc;

use alloy_primitives::B256;
use dashmap::mapref::entry::Entry;
use helix_types::BlsPublicKeyBytes;

use crate::FxDashMap;

/// Ordered so the stricter policy is the greater
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum MergePolicy {
    May,
    Must,
}

impl MergePolicy {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "may" => Some(Self::May),
            "must" => Some(Self::Must),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposerDelegation {
    pub delegate: BlsPublicKeyBytes,
    pub policy: MergePolicy,
    /// Hashes of the accepted block's required txs, `None` until a block is accepted
    pub required: Option<Arc<[B256]>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DelegationError {
    #[error("a block was accepted for this slot, so its delegate and a must policy are fixed")]
    Fixed,
    #[error("the builder is not the delegate this slot's proposer named")]
    NotDelegated,
    #[error("a block was already accepted for this slot")]
    AlreadyAccepted,
}

#[derive(Debug, Clone, Default)]
pub struct ProposerDelegations(Arc<FxDashMap<(u64, BlsPublicKeyBytes), ProposerDelegation>>);

impl ProposerDelegations {
    pub fn store(
        &self,
        slot: u64,
        proposer: BlsPublicKeyBytes,
        delegate: BlsPublicKeyBytes,
        policy: MergePolicy,
    ) -> Result<(), DelegationError> {
        match self.0.entry((slot, proposer)) {
            Entry::Vacant(entry) => {
                entry.insert(ProposerDelegation { delegate, policy, required: None });
            }
            Entry::Occupied(mut entry) => {
                let stored = entry.get_mut();
                let downgrade = stored.policy == MergePolicy::Must && policy == MergePolicy::May;
                if stored.required.is_some() && (stored.delegate != delegate || downgrade) {
                    return Err(DelegationError::Fixed);
                }
                stored.delegate = delegate;
                stored.policy = policy;
            }
        }
        Ok(())
    }

    pub fn get(&self, slot: u64, proposer: &BlsPublicKeyBytes) -> Option<ProposerDelegation> {
        self.0.get(&(slot, *proposer)).map(|stored| stored.clone())
    }

    pub fn is_delegate(
        &self,
        slot: u64,
        proposer: &BlsPublicKeyBytes,
        builder: &BlsPublicKeyBytes,
    ) -> bool {
        self.0.get(&(slot, *proposer)).is_some_and(|stored| stored.delegate == *builder)
    }

    /// The first block accepted for a slot is the one merged; later ones are refused
    pub fn accept_block(
        &self,
        slot: u64,
        proposer: &BlsPublicKeyBytes,
        builder: &BlsPublicKeyBytes,
        required: Arc<[B256]>,
    ) -> Result<(), DelegationError> {
        let mut stored = self.0.get_mut(&(slot, *proposer)).ok_or(DelegationError::NotDelegated)?;
        if stored.delegate != *builder {
            return Err(DelegationError::NotDelegated);
        }
        if stored.required.is_some() {
            return Err(DelegationError::AlreadyAccepted);
        }
        stored.required = Some(required);
        Ok(())
    }

    pub fn prune_before(&self, slot: u64) {
        self.0.retain(|(stored_slot, _), _| *stored_slot >= slot);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(byte: u8) -> BlsPublicKeyBytes {
        BlsPublicKeyBytes::repeat_byte(byte)
    }

    #[test]
    fn the_first_block_wins_and_fixes_the_delegation() {
        let delegations = ProposerDelegations::default();
        let (proposer, k, other) = (key(1), key(2), key(3));
        delegations.store(7, proposer, k, MergePolicy::Must).unwrap();
        // Before a block is accepted, preferences may change the delegate or the policy
        delegations.store(7, proposer, k, MergePolicy::May).unwrap();
        delegations.store(7, proposer, k, MergePolicy::Must).unwrap();

        assert_eq!(
            delegations.accept_block(7, &proposer, &other, Arc::new([])),
            Err(DelegationError::NotDelegated)
        );
        let required: Arc<[B256]> = Arc::new([B256::repeat_byte(9)]);
        delegations.accept_block(7, &proposer, &k, required.clone()).unwrap();
        assert_eq!(
            delegations.accept_block(7, &proposer, &k, Arc::new([])),
            Err(DelegationError::AlreadyAccepted)
        );

        assert_eq!(
            delegations.store(7, proposer, k, MergePolicy::May),
            Err(DelegationError::Fixed)
        );
        assert_eq!(
            delegations.store(7, proposer, other, MergePolicy::Must),
            Err(DelegationError::Fixed)
        );
        delegations.store(7, proposer, k, MergePolicy::Must).unwrap();
        assert_eq!(delegations.get(7, &proposer).and_then(|d| d.required), Some(required));
    }

    #[test]
    fn pruning_keeps_the_current_and_later_slots() {
        let delegations = ProposerDelegations::default();
        for slot in [6, 7, 8] {
            delegations.store(slot, key(1), key(2), MergePolicy::May).unwrap();
        }
        delegations.prune_before(7);
        assert!(delegations.get(6, &key(1)).is_none());
        assert!(delegations.is_delegate(7, &key(1), &key(2)));
        assert!(delegations.is_delegate(8, &key(1), &key(2)));
    }
}
