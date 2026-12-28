use std::sync::Arc;

use bitcoin::hashes::{sha256d, Hash, HashEngine};
use elements::BlockHash;
use lrumap::LruHashMap;
use serde::{Deserialize, Serialize};

use crate::{be::Txid, cache_counter, fetch::BlockTxids};

/// A LRU cache of the txids of a block, reused for the proofs of transactions of the same block.
///
/// An entry never changes, as the block hash commits to it, but its block may be reorged out:
/// users must check that the block is in the indexed chain on hits too.
pub struct BlockTxidsCache {
    cache: LruHashMap<BlockHash, Arc<BlockTxids>>,
}

impl BlockTxidsCache {
    /// Panics if `capacity` is less than 2, a requirement of [`LruHashMap`].
    pub fn new(capacity: usize) -> Self {
        Self {
            cache: LruHashMap::new(capacity),
        }
    }

    pub fn add(&mut self, block_hash: BlockHash, block: Arc<BlockTxids>) {
        self.cache.push(block_hash, block);
    }

    pub fn get(&mut self, block_hash: &BlockHash) -> Option<Arc<BlockTxids>> {
        let block = self.cache.get(block_hash).cloned();
        cache_counter("block_txids_cache", block.is_some());
        block
    }
}

/// Proof of inclusion of a transaction in a block, in the format of the Esplora API.
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
pub struct MerkleProof {
    /// Height of the block including the transaction
    pub block_height: u32,
    /// Sibling hashes from the leaf to the root. They are not txids, except the first, but they
    /// are serialized in the same byte order.
    pub merkle: Vec<Txid>,
    /// 0-based position of the transaction in the block
    pub pos: usize,
}

impl MerkleProof {
    /// Returns `None` if `txid` isn't in the block.
    pub fn new(block: &BlockTxids, txid: &Txid) -> Option<Self> {
        let pos = block.tx.iter().position(|t| t == txid)?;
        Some(Self {
            block_height: block.height,
            merkle: merkle_branch(&block.tx, pos),
            pos,
        })
    }
}

fn merkle_branch(txids: &[Txid], mut pos: usize) -> Vec<Txid> {
    let mut branch = Vec::new();
    let mut level = txids.to_vec();
    while level.len() > 1 {
        // the last hash of a level with an odd number of them is paired with itself
        branch.extend(level.get(pos ^ 1).or(level.get(pos)));
        level = level
            .chunks(2)
            .filter_map(|pair| Some(hash_pair(pair.first()?, pair.last()?)))
            .collect();
        pos /= 2;
    }
    branch
}

fn hash_pair(left: &Txid, right: &Txid) -> Txid {
    let mut engine = sha256d::Hash::engine();
    engine.input(left.as_byte_array());
    engine.input(right.as_byte_array());
    Txid::from_raw_hash(sha256d::Hash::from_engine(engine))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_txids_cache_evicts_over_capacity() {
        let hash = |n: u8| BlockHash::from_byte_array([n; 32]);
        let mut cache = BlockTxidsCache::new(2);
        for n in [1, 2, 3] {
            let (height, tx) = (n.into(), vec![]);
            cache.add(hash(n), Arc::new(BlockTxids { height, tx }));
            assert_eq!(cache.get(&hash(n)).unwrap().height, height);
        }
        assert!(cache.get(&hash(1)).is_none());
    }

    #[test]
    fn merkle_branch_gives_the_root() {
        for n in [1u8, 2, 3, 5, 8] {
            let tx: Vec<_> = (0..n).map(|i| Txid::from_array([i; 32])).collect();
            let expected =
                bitcoin::merkle_tree::calculate_root(tx.iter().map(|t| t.bitcoin().to_raw_hash()))
                    .unwrap();
            let block = BlockTxids { height: 7, tx };

            for (pos, txid) in block.tx.iter().enumerate() {
                let proof = MerkleProof::new(&block, txid).unwrap();
                assert_eq!((proof.block_height, proof.pos), (7, pos));

                let mut index = pos;
                let root = proof.merkle.iter().fold(*txid, |hash, sibling| {
                    let parent = if index % 2 == 0 {
                        hash_pair(&hash, sibling)
                    } else {
                        hash_pair(sibling, &hash)
                    };
                    index /= 2;
                    parent
                });
                assert_eq!(root, Txid::from_raw_hash(expected), "{n} txs, pos {pos}");
            }
            assert!(MerkleProof::new(&block, &Txid::from_array([0xff; 32])).is_none());
        }
    }
}
