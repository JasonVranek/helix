//! Inclusion lists a proposer's sidecar uploads under the `il` param of its request auth, and the
//! signed ack the relay answers a bid request with: whether the served payload holds every
//! transaction of the list. A proof of concept: only the served bid is checked, and builders
//! never see the list.

use std::sync::Arc;

use alloy_primitives::{B256, keccak256};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use helix_types::{BlsKeypair, BlsPublicKeyBytes, GloasBidSubmission, gloas};
use parking_lot::Mutex;
use rustc_hash::{FxHashMap, FxHashSet};
use sha2::{Digest, Sha256};
use ssz::Encode;
use ssz_derive::{Decode, Encode};
use ssz_types::{
    FixedVector, VariableList,
    typenum::{U48, U64, U96},
};
use tree_hash::TreeHash;
use tree_hash_derive::TreeHash;

/// The auth param, and preference data key, of an inclusion list
pub const IL_KEY: &str = "il";
/// The auth param, and preference data key, of the proposer's own block for merging
pub const MERGE_KEY: &str = "merge";
/// "IL" and the application domain mask's low bytes
const IL_ACK_DOMAIN_TYPE: [u8; 4] = [0x49, 0x4c, 0x00, 0x01];
pub const MAX_LIST_BYTES: usize = 1 << 20;
/// Slots a list is kept for after its own
const KEEP_SLOTS: u64 = 4;

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode, TreeHash)]
pub struct IlAck {
    pub slot: u64,
    pub proposer_pubkey: FixedVector<u8, U48>,
    /// SHA-256 of the uploaded list
    pub il_hash: B256,
    /// The served bid's
    pub block_hash: B256,
    pub satisfied: bool,
    /// Hashes of the list's transactions the payload lacks
    pub missing: VariableList<B256, U64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub struct SignedIlAck {
    pub message: IlAck,
    pub signature: FixedVector<u8, U96>,
}

pub struct StoredList {
    pub tx_hashes: Vec<B256>,
}

/// Lists by slot, proposer and hash
#[derive(Default)]
pub struct InclusionLists(Mutex<FxHashMap<(u64, BlsPublicKeyBytes, B256), Arc<StoredList>>>);

impl InclusionLists {
    /// Stores `list`, an SSZ `List[Transaction]`, if its hash is `committed`
    pub fn insert(
        &self,
        slot: u64,
        proposer: BlsPublicKeyBytes,
        committed: B256,
        list: &[u8],
    ) -> Result<(), &'static str> {
        if list.len() > MAX_LIST_BYTES {
            return Err("the list is too large");
        }
        let hash = B256::from_slice(&Sha256::digest(list));
        if hash != committed {
            return Err("the il param is not the hash of the list");
        }
        let txs =
            gloas::transaction_list(list).ok_or("the list is not an SSZ List[Transaction]")?;
        let tx_hashes = txs.into_iter().map(keccak256).collect();
        self.insert_hashes(slot, proposer, hash, tx_hashes);
        Ok(())
    }

    /// Stores the transaction hashes of an upload already checked against its hash
    pub fn insert_hashes(
        &self,
        slot: u64,
        proposer: BlsPublicKeyBytes,
        hash: B256,
        tx_hashes: Vec<B256>,
    ) {
        let mut lists = self.0.lock();
        lists.retain(|(kept, ..), _| kept + KEEP_SLOTS >= slot);
        lists.insert((slot, proposer, hash), Arc::new(StoredList { tx_hashes }));
    }

    pub fn get(
        &self,
        slot: u64,
        proposer: &BlsPublicKeyBytes,
        hash: B256,
    ) -> Option<Arc<StoredList>> {
        self.0.lock().get(&(slot, *proposer, hash)).cloned()
    }
}

/// Whether `value` is a `merge` param: the proposer may or must have its own block merged
pub fn is_merge_policy(value: &str) -> bool {
    matches!(value, "may" | "must")
}

pub struct StoredBlock {
    pub block_hash: B256,
    pub tx_hashes: Vec<B256>,
}

/// The proposer's own block for merging, one per slot and proposer: the merging tile forwards a
/// block as soon as it has the slot's attributes, so a second could not replace the first
#[derive(Default)]
pub struct ProposerBlocks(Mutex<FxHashMap<(u64, BlsPublicKeyBytes), Arc<StoredBlock>>>);

impl ProposerBlocks {
    /// Holds `block` unless the proposer already has one for the slot
    pub fn insert_new(&self, slot: u64, proposer: BlsPublicKeyBytes, block: StoredBlock) -> bool {
        let mut blocks = self.0.lock();
        blocks.retain(|(kept, _), _| kept + KEEP_SLOTS >= slot);
        match blocks.entry((slot, proposer)) {
            std::collections::hash_map::Entry::Occupied(_) => false,
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(Arc::new(block));
                true
            }
        }
    }

    pub fn remove(&self, slot: u64, proposer: &BlsPublicKeyBytes) {
        self.0.lock().remove(&(slot, *proposer));
    }

    pub fn get(&self, slot: u64, proposer: &BlsPublicKeyBytes) -> Option<Arc<StoredBlock>> {
        self.0.lock().get(&(slot, *proposer)).cloned()
    }
}

/// The value of `key` among an auth's params
pub fn auth_param<'a>(params: &'a str, key: &str) -> Option<&'a str> {
    params
        .split('&')
        .find_map(|pair| pair.split_once('=').filter(|(k, _)| *k == key).map(|(_, v)| v))
}

/// The hash a payload hash param names: base64url, unpadded, of SHA-256
pub fn param_hash(value: &str) -> Option<B256> {
    let bytes = URL_SAFE_NO_PAD.decode(value).ok()?;
    (bytes.len() == 32).then(|| B256::from_slice(&bytes))
}

/// The domain of an ack: the genesis fork version and a zero root, like builder messages
pub fn il_ack_domain(genesis_fork_version: [u8; 4]) -> B256 {
    let mut fork_data = [0u8; 64];
    fork_data[..4].copy_from_slice(&genesis_fork_version);
    let fork_data_root = Sha256::digest(fork_data);
    let mut domain = [0u8; 32];
    domain[..4].copy_from_slice(&IL_ACK_DOMAIN_TYPE);
    domain[4..].copy_from_slice(&fork_data_root[..28]);
    B256::from(domain)
}

/// The SSZ `SignedIlAck` for the served payload, signed by the relay's bid key
pub fn signed_ack(
    keypair: &BlsKeypair,
    domain: B256,
    slot: u64,
    proposer: &BlsPublicKeyBytes,
    il_hash: B256,
    list: &StoredList,
    served: &GloasBidSubmission,
) -> (IlAck, Vec<u8>) {
    let included: FxHashSet<B256> = served.transactions().map(keccak256).collect();
    let missing: Vec<B256> =
        list.tx_hashes.iter().filter(|hash| !included.contains(*hash)).copied().collect();
    let message = IlAck {
        slot,
        proposer_pubkey: FixedVector::new(proposer.0.to_vec()).expect("48 bytes"),
        il_hash,
        block_hash: served.bid_trace().block_hash,
        satisfied: missing.is_empty(),
        missing: VariableList::new(missing.into_iter().take(64).collect()).expect("at most 64"),
    };
    let signed = sign_ack(keypair, domain, message.clone());
    (message, signed)
}

fn sign_ack(keypair: &BlsKeypair, domain: B256, message: IlAck) -> Vec<u8> {
    let root = gloas::signing_root(message.tree_hash_root(), domain);
    let signature = keypair.sk.sign(root).serialize().to_vec();
    SignedIlAck { message, signature: FixedVector::new(signature).expect("96 bytes") }
        .as_ssz_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_policy_is_may_or_must() {
        assert!(is_merge_policy("may") && is_merge_policy("must"));
        // A hash, as the param was before blocks were signed, is not a policy
        assert!(!is_merge_policy("ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0"));
        assert!(!is_merge_policy("MAY") && !is_merge_policy(""));
    }

    #[test]
    fn holds_one_block_per_slot_and_proposer() {
        let blocks = ProposerBlocks::default();
        let block = |byte| StoredBlock { block_hash: B256::repeat_byte(byte), tx_hashes: vec![] };
        let (a, b) = (BlsPublicKeyBytes::repeat_byte(1), BlsPublicKeyBytes::repeat_byte(2));
        assert!(blocks.insert_new(10, a, block(1)));
        assert!(!blocks.insert_new(10, a, block(2)), "a second block for the slot");
        assert_eq!(blocks.get(10, &a).unwrap().block_hash, B256::repeat_byte(1));
        assert!(blocks.insert_new(10, b, block(3)) && blocks.insert_new(11, a, block(4)));

        blocks.remove(10, &a);
        assert!(blocks.get(10, &a).is_none());
        // Kept for KEEP_SLOTS slots after their own
        assert!(blocks.insert_new(10 + KEEP_SLOTS + 1, a, block(5)));
        assert!(blocks.get(10, &b).is_none());
        assert!(blocks.get(11, &a).is_some());
    }

    const ACK_VECTOR_DOMAIN: &str =
        "0x494c00010b41be4cdb34d183dddca5398337626dcdcfaf1720c1202d3b95f84e";
    const ACK_VECTOR: &str = "64000000a97c0b14432f589d5cfdcf681ad3f69171d682dbb574c9429a6bc748debf5d68899941e12c3fadfff61b91ec9704ddf910dfe3fdd512f341339c7751b153892d66256cc87a756db948341f237310a40a37fe47d110a8a659bdbf9646633f5582070000000000000011111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111122222222222222222222222222222222222222222222222222222222222222223333333333333333333333333333333333333333333333333333333333333333007d0000004444444444444444444444444444444444444444444444444444444444444444";

    /// Shared with the IL module, which verifies this ack
    #[test]
    fn ack_vector() {
        let mut secret = [0u8; 32];
        secret[31] = 42;
        let sk = helix_types::BlsSecretKey::deserialize(&secret).unwrap();
        let keypair = BlsKeypair::from_components(sk.public_key(), sk);
        let message = IlAck {
            slot: 7,
            proposer_pubkey: FixedVector::new(vec![0x11; 48]).unwrap(),
            il_hash: B256::repeat_byte(0x22),
            block_hash: B256::repeat_byte(0x33),
            satisfied: false,
            missing: VariableList::new(vec![B256::repeat_byte(0x44)]).unwrap(),
        };
        let domain = il_ack_domain([0x10, 0x00, 0x00, 0x38]);
        let ack = alloy_primitives::hex::encode(sign_ack(&keypair, domain, message));
        assert_eq!(domain.to_string(), ACK_VECTOR_DOMAIN);
        assert_eq!(ack, ACK_VECTOR);
    }

    #[test]
    fn finds_a_param() {
        let params = "il=abc&il-value=5";
        assert_eq!(auth_param(params, "il"), Some("abc"));
        assert_eq!(auth_param(params, "il-value"), Some("5"));
        assert_eq!(auth_param(params, "i"), None);
        assert_eq!(auth_param("", "il"), None);
    }

    #[test]
    fn hash_param_round_trips() {
        let list = [0u8; 10];
        let hash = B256::from_slice(&Sha256::digest(list));
        assert_eq!(param_hash(&URL_SAFE_NO_PAD.encode(hash)), Some(hash));
        assert_eq!(param_hash("abc"), None);
    }

    #[test]
    fn stores_a_list_by_hash() {
        let lists = InclusionLists::default();
        let proposer = BlsPublicKeyBytes::repeat_byte(1);
        let txs: Vec<Vec<u8>> = vec![vec![1, 2, 3], vec![4]];
        let list = txs.as_ssz_bytes();
        let hash = B256::from_slice(&Sha256::digest(&list));
        lists.insert(10, proposer, hash, &list).unwrap();
        let stored = lists.get(10, &proposer, hash).unwrap();
        assert_eq!(stored.tx_hashes, [keccak256([1, 2, 3]), keccak256([4])]);
        assert!(lists.insert(11, proposer, B256::ZERO, &list).is_err(), "another hash");
        let bad = [1u8, 2];
        let bad_hash = B256::from_slice(&Sha256::digest(bad));
        assert!(lists.insert(11, proposer, bad_hash, &bad).is_err(), "not a list");
        lists.insert(20, proposer, hash, &list).unwrap();
        assert!(lists.get(10, &proposer, hash).is_none(), "pruned");
    }
}
