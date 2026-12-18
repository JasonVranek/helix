//! What the relay answers under one param key of a bid request's auth, for the bid it serves,
//! signed with the relay's key. It rides beside the bid, in the `X-Builder-Entries` header, so
//! the bid stays the builder API's type. Commit-Boost's `SignedBidEntry` is the same container.

use alloy_primitives::B256;
use serde::{Deserialize, Serialize};
use ssz_derive::{Decode, Encode};
use ssz_types::{
    VariableList,
    typenum::{U16, U64, U256},
};
use tree_hash::TreeHash;
use tree_hash_derive::TreeHash;

use crate::{BlsKeypair, BlsPublicKeyBytes, BlsSignatureBytes, SigningData};

/// A fixed domain, like the relay's other messages, so an entry verifies with the relay's key
/// alone
pub const BID_ENTRY_DOMAIN: B256 = {
    let mut domain = [0u8; 32];
    let name = b"bid-entry";
    let mut i = 0;
    while i < name.len() {
        domain[32 - name.len() + i] = name[i];
        i += 1;
    }
    B256::new(domain)
};

crate::ssz_bytes_wrapper! {
    /// ByteList[64]: a param key
    pub struct BidEntryKey;
    max = U64;
}

crate::ssz_bytes_wrapper! {
    /// ByteList[256]: the relay’s answer under the key
    pub struct BidEntryValue;
    max = U256;
}

pub type BidEntries = VariableList<SignedBidEntry, U16>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode, TreeHash)]
pub struct BidEntry {
    #[serde(with = "serde_utils::quoted_u64")]
    pub slot: u64,
    pub proposer_pubkey: BlsPublicKeyBytes,
    pub block_hash: B256,
    pub key: BidEntryKey,
    pub value: BidEntryValue,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
pub struct SignedBidEntry {
    pub message: BidEntry,
    pub signature: BlsSignatureBytes,
}

impl BidEntry {
    pub fn sign(self, relay: &BlsKeypair) -> SignedBidEntry {
        let root = SigningData { object_root: self.tree_hash_root(), domain: BID_ENTRY_DOMAIN }
            .tree_hash_root();
        let signature = BlsSignatureBytes::from(relay.sk.sign(root).serialize());
        SignedBidEntry { message: self, signature }
    }
}

