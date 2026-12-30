use std::{
    cmp::Ordering,
    collections::HashMap,
    sync::{
        atomic::{self, AtomicU64},
        Arc,
    },
    time::{Duration, Instant},
};

use crate::{
    server::{
        derivation_cache::DerivationCache,
        merkle_proof::BlockTxidsCache,
        subscription::{
            SubscriptionError, SubscriptionEvent, SubscriptionId, SubscriptionReceiver,
            Subscriptions,
        },
        Mempool,
    },
    store::{AnyStore, BlockMeta},
    threads::blocks::within_reorg_window,
    ScriptHash, Timestamp,
};
use age::x25519::Identity;
use bitcoin::{key::Secp256k1, secp256k1::All, PrivateKey};
use elements::BlockHash;
use tokio::sync::{Mutex, RwLock, Semaphore};

use super::{sign::p2pkh, Error};

const DESCRIPTOR_METRICS_RETENTION: Duration = Duration::from_secs(24 * 60 * 60);
const DESCRIPTOR_METRICS_PRUNE_INTERVAL: Duration = Duration::from_secs(60 * 60);
/// Max blocks between the tip of the node and the indexed one for [`State::final_height`]
const MAX_TIP_DISTANCE: i64 = 10;

pub struct State {
    /// An asymmetric encryption key, the public key is used to optionally encrypt the descriptor field so that it's harder to leak it.
    pub key: Identity,

    /// The private key of the server address used to sign responses
    pub wif_key: PrivateKey,

    pub store: AnyStore,
    pub mempool: Mutex<Mempool>,
    pub mempool_cache: Mutex<HashMap<crate::be::Txid, crate::be::MempoolTx>>,
    pub blocks_hash_ts: Mutex<Vec<(BlockHash, Timestamp)>>, // TODO should be moved into the Store, but in memory for db

    /// Incremented at the start and at the end of every update of the indexed blocks, so it is
    /// odd while one is in progress. See [`State::begin_block_update`].
    block_update_seq: AtomicU64,

    pub secp: Secp256k1<All>,

    pub max_addresses: usize,
    pub max_txs_seen: usize,
    pub descriptor_limits: crate::be::DescriptorLimits,
    pub max_derivations_per_request: usize,

    pub cache_control_seconds: u32,

    pub server_timing: bool,

    pub derivation_cache: Mutex<DerivationCache>,

    pub block_txids_cache: Mutex<BlockTxidsCache>,

    /// Blocks deeper than this can't be reorged out, the server lacks the data to roll them back.
    /// With 0 there is no such depth: the option says nothing on how deep a reorg can be, and the
    /// in-memory store can roll back every block.
    pub reorg_data_keep_heights: u32,

    /// One permit per core, held while deriving scripts on the blocking thread pool.
    pub derivation_permits: Arc<Semaphore>,

    pub cached_fee_estimates: RwLock<(HashMap<u16, f64>, Option<Instant>)>,

    descriptor_metrics: Mutex<DescriptorMetrics>,
    descriptor_max_used_index: Mutex<HashMap<u64, Option<u32>>>,
    subscriptions: Mutex<Subscriptions>,
}

impl State {
    pub fn new(
        store: AnyStore,
        key: Identity,
        wif_key: PrivateKey,
        config: StateConfig,
    ) -> Result<Self, Error> {
        Ok(State {
            key,
            wif_key,
            store,
            mempool: Mutex::new(Mempool::new()),
            mempool_cache: Mutex::new(HashMap::new()),
            blocks_hash_ts: Mutex::new(Vec::new()),
            block_update_seq: AtomicU64::new(0),
            secp: bitcoin::key::Secp256k1::new(),
            max_addresses: config.max_addresses,
            max_txs_seen: config.max_txs_seen,
            descriptor_limits: config.descriptor_limits,
            max_derivations_per_request: config.max_derivations_per_request,
            cache_control_seconds: config.cache_control_seconds,
            server_timing: config.server_timing,
            derivation_cache: Mutex::new(DerivationCache::new(config.derivation_cache_capacity)),
            block_txids_cache: Mutex::new(BlockTxidsCache::new(config.block_txids_cache_capacity)),
            reorg_data_keep_heights: config.reorg_data_keep_heights,
            derivation_permits: Arc::new(Semaphore::new(
                std::thread::available_parallelism().map_or(1, |cores| cores.get()),
            )),
            cached_fee_estimates: RwLock::new((HashMap::new(), None)),
            descriptor_metrics: Mutex::new(DescriptorMetrics::new()),
            descriptor_max_used_index: Mutex::new(HashMap::new()),
            subscriptions: Mutex::new(Subscriptions::new(
                config.subscription_limits.max_active_subscriptions,
                config.subscription_limits.max_scripts_per_subscription,
            )),
        })
    }

    /// The tip of the blockchain, in other words the block with highest height
    /// It must be granted if returned tip is `Some(x)`, `self.block_hash_ts.get(x)` is some.
    pub async fn tip_height(&self) -> Option<u32> {
        (self.blocks_hash_ts.lock().await.len() as u32).checked_sub(1)
    }

    /// Whether a block is too deep to be reorged out: the server doesn't keep the data to roll it
    /// back. `None` if the block isn't in the indexed chain, checked together with the depth
    /// because a reorg between the two would make a stale block final.
    pub async fn is_final(&self, height: u32, block_hash: BlockHash) -> Option<bool> {
        let blocks_hash_ts = self.blocks_hash_ts.lock().await;
        let (indexed_hash, _) = blocks_hash_ts.get(height as usize)?;
        if *indexed_hash != block_hash {
            return None;
        }
        let tip = (blocks_hash_ts.len() as u32).checked_sub(1)?;
        Some(self.is_height_final(tip, height))
    }

    fn is_height_final(&self, tip: u32, height: u32) -> bool {
        let keep_heights = self.reorg_data_keep_heights;
        keep_heights > 0 && !within_reorg_window(tip, height, keep_heights)
    }

    /// The height of the block with the given hash if it's in the indexed chain and final, see
    /// [`State::is_final`].
    ///
    /// `confirmations` are the ones seen by the node. They give the height without an index by
    /// hash, which would take hundreds of MB, but only about: the tip of the node may not be the
    /// indexed one. So the hash is searched in the blocks around, and a final block is not found
    /// if the two tips are more than [`MAX_TIP_DISTANCE`] apart.
    pub async fn final_height(&self, hash: BlockHash, confirmations: u32) -> Option<u32> {
        if confirmations == 0 {
            return None; // stale
        }
        let blocks_hash_ts = self.blocks_hash_ts.lock().await;
        let tip = blocks_hash_ts.len().checked_sub(1)?;
        // the height if the tips are the same, negative if the node is ahead of a short chain
        let expected = tip as i64 + 1 - i64::from(confirmations);
        let start = usize::try_from((expected - MAX_TIP_DISTANCE).max(0)).ok()?;
        let end = usize::try_from(expected + MAX_TIP_DISTANCE).ok()?.min(tip);
        let blocks = blocks_hash_ts.get(start..=end)?;
        let height = (start + blocks.iter().position(|b| b.0 == hash)?) as u32;
        self.is_height_final(tip as u32, height).then_some(height)
    }

    pub async fn tip(&self) -> Option<crate::BlockMeta> {
        let blocks_hash_ts = self.blocks_hash_ts.lock().await;
        let height = (blocks_hash_ts.len() as u32).checked_sub(1);
        let hash_timestamp = blocks_hash_ts.last();
        match (hash_timestamp, height) {
            (Some((hash, timestamp)), Some(height)) => Some(crate::BlockMeta {
                h: height,
                b: *hash,
                t: *timestamp,
            }),
            _ => None,
        }
    }

    pub async fn tip_hash(&self) -> Option<BlockHash> {
        let blocks_hash_ts = self.blocks_hash_ts.lock().await;
        blocks_hash_ts.last().map(|e| e.0)
    }

    pub async fn tip_timestamp(&self) -> Option<Timestamp> {
        let blocks_hash_ts = self.blocks_hash_ts.lock().await;
        blocks_hash_ts.last().map(|e| e.1)
    }

    pub async fn block_hash(&self, height: u32) -> Option<BlockHash> {
        let blocks_hash_ts = self.blocks_hash_ts.lock().await;
        blocks_hash_ts.get(height as usize).map(|e| e.0)
    }
    pub async fn set_hash_ts(&self, meta: &BlockMeta) {
        let mut blocks_hash_ts = self.blocks_hash_ts.lock().await;
        update_hash_ts(&mut blocks_hash_ts, meta);
    }

    /// Marks the start of an update of the indexed blocks, ending when the returned guard is
    /// dropped. An update covers both the store and `blocks_hash_ts`, which are not written
    /// atomically: readers compare [`State::block_update_seq`] before and after their reads to
    /// detect an update overlapping them.
    pub fn begin_block_update(&self) -> BlockUpdateGuard<'_> {
        let previous = self.block_update_seq.fetch_add(1, atomic::Ordering::SeqCst);
        debug_assert!(previous % 2 == 0, "nested block update");
        BlockUpdateGuard {
            seq: &self.block_update_seq,
        }
    }

    /// Current value of the block update counter, odd while an update is in progress.
    pub fn block_update_seq(&self) -> u64 {
        self.block_update_seq.load(atomic::Ordering::SeqCst)
    }

    pub fn address(&self) -> bitcoin::Address {
        p2pkh(&self.secp, &self.wif_key)
    }

    /// Runs `f` against the store on tokio's blocking thread pool and awaits its result.
    ///
    /// Store calls are synchronous and, with RocksDB, may wait on disk: running them directly
    /// in an async task stalls every other task scheduled on the same worker, the whole server
    /// on a `current_thread` runtime. Callers should batch all the lookups they can into one
    /// call, since each one is a round trip to the blocking pool.
    ///
    /// Errors returned by `f`, and a panic inside it, are mapped to [`Error::String`].
    pub(crate) async fn store_blocking<T, F>(self: &Arc<Self>, f: F) -> Result<T, Error>
    where
        F: FnOnce(&AnyStore) -> anyhow::Result<T> + Send + 'static,
        T: Send + 'static,
    {
        let state = Arc::clone(self);
        tokio::task::spawn_blocking(move || f(&state.store))
            .await
            .map_err(|e| {
                log::error!("store task failed: {e}");
                Error::String(format!("store task failed: {e}"))
            })?
            .map_err(|e| {
                log::error!("store error: {e}");
                Error::String(e.to_string())
            })
    }

    pub async fn record_descriptor_access(&self, id: u64) {
        let mut descriptor_metrics = self.descriptor_metrics.lock().await;
        descriptor_metrics.record(id, Instant::now());
        crate::set_unique_descriptors(descriptor_metrics.unique_count());
    }

    pub async fn record_descriptor_scan_max_used_index(&self, id: u64, index: Option<u32>) {
        let mut descriptor_max_used_index = self.descriptor_max_used_index.lock().await;
        record_descriptor_scan_max_used_index(&mut descriptor_max_used_index, id, index);
    }

    pub(crate) async fn descriptor_max_used_index(&self, id: u64) -> Option<Option<u32>> {
        self.descriptor_max_used_index
            .lock()
            .await
            .get(&id)
            .copied()
    }

    pub async fn descriptor_max_used_index_snapshot(&self) -> (usize, Vec<(u64, u32)>) {
        let descriptor_max_used_index = self.descriptor_max_used_index.lock().await;
        descriptor_max_used_index_snapshot(&descriptor_max_used_index)
    }

    pub async fn update_descriptor_max_used_index_metrics(&self) {
        let descriptor_max_used_index = self.descriptor_max_used_index.lock().await;
        crate::set_descriptor_max_used_index_buckets(
            descriptor_max_used_index
                .values()
                .filter_map(|index| *index),
        );
    }

    pub(crate) async fn notify_subscription_scripts<I>(
        &self,
        event: SubscriptionEvent,
        scripts: I,
    ) -> usize
    where
        I: IntoIterator<Item = ScriptHash>,
    {
        self.subscriptions
            .lock()
            .await
            .notify_scripts(event, scripts)
    }

    pub(crate) async fn notify_all_subscriptions(&self, event: SubscriptionEvent) -> usize {
        self.subscriptions.lock().await.notify_all(event)
    }

    pub(crate) async fn notify_block_tip_subscriptions<I>(&self, scripts: I) -> usize
    where
        I: IntoIterator<Item = ScriptHash>,
    {
        self.subscriptions.lock().await.notify_block_tip(scripts)
    }

    pub(crate) async fn subscribe_scripts(
        &self,
        scripts: Vec<ScriptHash>,
        descriptors: HashMap<u64, u32>,
    ) -> Result<(SubscriptionId, SubscriptionReceiver), SubscriptionError> {
        self.subscriptions
            .lock()
            .await
            .subscribe(scripts, descriptors)
    }

    pub(crate) async fn max_scripts_per_subscription(&self) -> usize {
        self.subscriptions
            .lock()
            .await
            .max_scripts_per_subscription()
    }

    pub(crate) async fn subscription_expansion_range(
        &self,
        descriptor_id: u64,
        watch_count: u32,
    ) -> Option<(u32, u32)> {
        self.subscriptions
            .lock()
            .await
            .expansion_range(descriptor_id, watch_count)
    }

    pub(crate) async fn expand_subscriptions(
        &self,
        descriptor_id: u64,
        start: u32,
        scripts: &[ScriptHash],
    ) -> usize {
        self.subscriptions
            .lock()
            .await
            .expand(descriptor_id, start, scripts)
    }

    pub(crate) async fn unsubscribe(&self, id: SubscriptionId) -> bool {
        self.subscriptions.lock().await.unsubscribe(id)
    }
}

fn record_descriptor_scan_max_used_index(
    descriptor_max_used_index: &mut HashMap<u64, Option<u32>>,
    id: u64,
    index: Option<u32>,
) {
    descriptor_max_used_index
        .entry(id)
        .and_modify(|max_index| {
            if let Some(index) = index {
                *max_index = Some(max_index.map_or(index, |max_index| max_index.max(index)));
            }
        })
        .or_insert(index);
}

fn descriptor_max_used_index_snapshot(
    descriptor_max_used_index: &HashMap<u64, Option<u32>>,
) -> (usize, Vec<(u64, u32)>) {
    let mut top_indexes: Vec<_> = descriptor_max_used_index
        .iter()
        .filter_map(|(id, index)| index.map(|index| (*id, index)))
        .collect();
    top_indexes.sort_unstable_by(|(a_id, a_index), (b_id, b_index)| {
        b_index.cmp(a_index).then_with(|| a_id.cmp(b_id))
    });
    top_indexes.truncate(3);

    (descriptor_max_used_index.len(), top_indexes)
}

fn update_hash_ts(blocks_hash_ts: &mut Vec<(BlockHash, u32)>, meta: &BlockMeta) {
    match blocks_hash_ts.len().cmp(&(meta.height() as usize)) {
        Ordering::Less => {
            error_panic!(
                "unexpected: height:{} blocks_hash_ts:{}",
                meta.height(),
                blocks_hash_ts.len()
            );
        }
        Ordering::Equal => {
            // Most common case of adding a new block
            blocks_hash_ts.push((meta.hash(), meta.timestamp()))
        }
        Ordering::Greater => {
            // We are reorging
            if let Some(e) = blocks_hash_ts.get_mut(meta.height() as usize) {
                e.0 = meta.hash();
                e.1 = meta.timestamp();
            }
            blocks_hash_ts.truncate(meta.height() as usize + 1); // if the reorg is longer than one block, we need to truncate the vector
        }
    }

    assert_eq!(blocks_hash_ts.len() as u32 - 1, meta.height());
}

struct DescriptorMetrics {
    last_seen: HashMap<u64, Instant>,
    last_prune: Instant,
}

impl DescriptorMetrics {
    fn new() -> Self {
        Self {
            last_seen: HashMap::new(),
            last_prune: Instant::now(),
        }
    }

    fn record(&mut self, id: u64, now: Instant) {
        self.last_seen.insert(id, now);
        if now.duration_since(self.last_prune) >= DESCRIPTOR_METRICS_PRUNE_INTERVAL {
            self.prune(now);
            self.last_prune = now;
        }
    }

    fn prune(&mut self, now: Instant) {
        self.last_seen
            .retain(|_, last_seen| now.duration_since(*last_seen) <= DESCRIPTOR_METRICS_RETENTION);
    }

    fn unique_count(&self) -> usize {
        self.last_seen.len()
    }
}

pub struct SubscriptionLimits {
    pub max_active_subscriptions: usize,
    pub max_scripts_per_subscription: usize,
}

pub struct StateConfig {
    pub max_addresses: usize,
    pub max_txs_seen: usize,
    pub descriptor_limits: crate::be::DescriptorLimits,
    pub max_derivations_per_request: usize,
    pub cache_control_seconds: u32,
    pub server_timing: bool,
    pub derivation_cache_capacity: usize,
    pub block_txids_cache_capacity: usize,
    pub reorg_data_keep_heights: u32,
    pub subscription_limits: SubscriptionLimits,
}

/// Ends the block update started by [`State::begin_block_update`] when dropped.
pub struct BlockUpdateGuard<'a> {
    seq: &'a AtomicU64,
}

impl Drop for BlockUpdateGuard<'_> {
    fn drop(&mut self) {
        // An update interrupted by a panic is left in progress: the indexed data may be half
        // written, so readers must not see it as consistent.
        if !std::thread::panicking() {
            self.seq.fetch_add(1, atomic::Ordering::SeqCst);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn test_update_vec() {
        let mut blocks_hash_ts = vec![(
            BlockHash::from_str("0000000000000000000000000000000000000000000000000000000000000000")
                .unwrap(),
            0,
        )];

        // Test adding a new block (height 1)
        let meta = BlockMeta::new(
            1,
            BlockHash::from_str("1111111111111111111111111111111111111111111111111111111111111111")
                .unwrap(),
            100,
        );
        update_hash_ts(&mut blocks_hash_ts, &meta);
        assert_eq!(blocks_hash_ts.len(), 2);
        assert_eq!(blocks_hash_ts[1].0, meta.hash());
        assert_eq!(blocks_hash_ts[1].1, meta.timestamp());

        // Test reorg a block (height 1)
        let meta2 = BlockMeta::new(
            1,
            BlockHash::from_str("2222222222222222222222222222222222222222222222222222222222222222")
                .unwrap(),
            101,
        );
        update_hash_ts(&mut blocks_hash_ts, &meta2);
        assert_eq!(blocks_hash_ts.len(), 2);
        assert_eq!(blocks_hash_ts[1].0, meta2.hash());
        assert_eq!(blocks_hash_ts[1].1, meta2.timestamp());

        // Test adding a new block (height 2)
        let meta3 = BlockMeta::new(
            2,
            BlockHash::from_str("3333333333333333333333333333333333333333333333333333333333333333")
                .unwrap(),
            102,
        );
        update_hash_ts(&mut blocks_hash_ts, &meta3);
        assert_eq!(blocks_hash_ts.len(), 3);
        assert_eq!(blocks_hash_ts[2].0, meta3.hash());
        assert_eq!(blocks_hash_ts[2].1, meta3.timestamp());

        // Test double reorg a block (height 1)
        let meta2 = BlockMeta::new(
            1,
            BlockHash::from_str("2222222222222222222222222222222222222222222222222222222222222222")
                .unwrap(),
            101,
        );
        update_hash_ts(&mut blocks_hash_ts, &meta2);
        assert_eq!(blocks_hash_ts.len(), 2);
        assert_eq!(blocks_hash_ts[1].0, meta2.hash());
        assert_eq!(blocks_hash_ts[1].1, meta2.timestamp());
    }

    #[tokio::test]
    async fn final_height_searches_around_the_confirmations() {
        let hash = |n: u32| BlockHash::from_str(&format!("{n:064x}")).unwrap();
        let mut state = crate::server::route::tests::route_test_state();
        assert_eq!(state.reorg_data_keep_heights, 6);
        assert!(state.final_height(hash(0), 1).await.is_none());

        let tip = 50;
        for height in 0..=tip {
            let meta = BlockMeta::new(height, hash(height), 0);
            state.set_hash_ts(&meta).await;
        }
        // the block at `height`, with the tip of the node `distance` blocks from the indexed one
        let get = |state: &State, height: u32, distance: i64| {
            let confirmations = i64::from(tip) + distance + 1 - i64::from(height);
            let found = state.final_height(hash(height), confirmations as u32);
            futures_util::FutureExt::now_or_never(found).unwrap()
        };
        for height in [0, 1, 20, 44] {
            for distance in [0, 1, 10, -1, -5] {
                assert_eq!(get(&state, height, distance), Some(height));
            }
            assert_eq!(get(&state, height, 11), None);
        }
        assert!(get(&state, 20, -10).is_some());
        assert_eq!(get(&state, 20, -11), None);
        assert_eq!(get(&state, 0, 1_000_000), None);

        // not deep enough, whatever the tip of the node is
        for height in [45, 50] {
            for distance in [0, 10] {
                assert_eq!(get(&state, height, distance), None);
            }
        }
        // stale for the node, not in the indexed chain, not indexed yet
        assert!(state.final_height(hash(20), 0).await.is_none());
        assert!(state.final_height(hash(99), 31).await.is_none());
        assert_eq!(get(&state, 51, 1), None);

        state.reorg_data_keep_heights = 0;
        assert_eq!(get(&state, 20, 0), None);
    }

    #[test]
    fn test_descriptor_metrics_record_and_prune() {
        let base = Instant::now();
        let mut metrics = DescriptorMetrics {
            last_seen: HashMap::new(),
            last_prune: base,
        };

        metrics.record(1, base);
        assert_eq!(metrics.unique_count(), 1);

        metrics.record(1, base + Duration::from_secs(1));
        assert_eq!(metrics.unique_count(), 1);

        metrics.record(2, base + Duration::from_secs(2));
        assert_eq!(metrics.unique_count(), 2);

        assert_eq!(metrics.unique_count(), 2);

        metrics.record(
            3,
            base + DESCRIPTOR_METRICS_RETENTION + DESCRIPTOR_METRICS_PRUNE_INTERVAL,
        );
        assert_eq!(metrics.unique_count(), 1);
    }

    #[test]
    fn test_record_descriptor_scan_max_used_index() {
        let mut descriptor_max_used_index = HashMap::new();

        record_descriptor_scan_max_used_index(&mut descriptor_max_used_index, 1, Some(20));
        record_descriptor_scan_max_used_index(&mut descriptor_max_used_index, 1, Some(10));
        record_descriptor_scan_max_used_index(&mut descriptor_max_used_index, 1, None);
        record_descriptor_scan_max_used_index(&mut descriptor_max_used_index, 1, Some(40));
        record_descriptor_scan_max_used_index(&mut descriptor_max_used_index, 2, None);
        record_descriptor_scan_max_used_index(&mut descriptor_max_used_index, 3, Some(30));

        assert_eq!(descriptor_max_used_index.get(&1), Some(&Some(40)));
        assert_eq!(descriptor_max_used_index.get(&2), Some(&None));
        assert_eq!(descriptor_max_used_index.get(&3), Some(&Some(30)));
    }

    #[test]
    fn test_descriptor_max_used_index_snapshot_returns_total_and_top_three() {
        let descriptor_max_used_index = HashMap::from([
            (1, Some(20)),
            (2, None),
            (3, Some(30)),
            (4, Some(10)),
            (5, Some(40)),
            (6, Some(40)),
        ]);

        let (total_descriptors, top_indexes) =
            descriptor_max_used_index_snapshot(&descriptor_max_used_index);

        assert_eq!(total_descriptors, 6);
        assert_eq!(top_indexes, vec![(5, 40), (6, 40), (3, 30)]);
    }
}
