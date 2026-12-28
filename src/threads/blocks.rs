use crate::{
    be::Family,
    fetch::{ChainStatus, Client},
    server::{Error, State, SubscriptionEvent},
    store::{BlockMeta, Store},
    OutPoint, TxSeen, V,
};
use std::{
    collections::BTreeMap,
    future::Future,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::time::sleep;

/// How often the node tip is re-read while catching up, to decide when reorg data writes
/// must be enabled. A stale (lower) tip only enables them earlier, never later.
const NODE_TIP_REFRESH_INTERVAL: Duration = Duration::from_secs(60);

pub(crate) async fn blocks_infallible(
    shared_state: Arc<State>,
    client: Client,
    family: Family,
    initial_sync_tx: tokio::sync::oneshot::Sender<()>,
    shutdown_signal: impl Future<Output = ()>,
    logs_rocksdb_stat_every_minutes: u64,
    reorg_data_keep_heights: u32,
) {
    if let Err(e) = index(
        shared_state,
        client,
        family,
        initial_sync_tx,
        shutdown_signal,
        logs_rocksdb_stat_every_minutes,
        reorg_data_keep_heights,
    )
    .await
    {
        log::error!("{e:?}");
    }
}

async fn get_next_block_to_index(
    last_indexed: &mut Option<BlockMeta>,
    client: &Client,
    family: Family,
    state: &Arc<State>,
    initial_sync_tx: &mut Option<tokio::sync::oneshot::Sender<()>>,
) -> Option<BlockMeta> {
    match last_indexed.as_ref() {
        Some(last) => {
            match client.get_next(last, family).await {
                Ok(ChainStatus::NewBlock(next)) => Some(next),
                Ok(ChainStatus::Reorg) => {
                    log::warn!("reorg happened! {last:?} removed from the chain");

                    // TEST ONLY: Allow test to inject a crash before reorg is processed.
                    // This demonstrates the problem: reorg data is only in memory, so if
                    // the process crashes here, the reorg data is lost forever.
                    // Only enabled with the 'reorg_crash_test' feature flag.
                    #[cfg(feature = "reorg_crash_test")]
                    if std::env::var("WATERFALLS_TEST_CRASH_ON_REORG").is_ok() {
                        log::error!("WATERFALLS_TEST_CRASH_ON_REORG is set, intentionally panicking before processing reorg");
                        panic!("TEST CRASH: Simulating crash before reorg processing (reorg data will be lost)");
                    }

                    let reorged_height = last.height;
                    let previous_height = reorged_height - 1;
                    let block_update = state.begin_block_update();
                    let previous_block_meta = {
                        let mut blocks_hash_ts = state.blocks_hash_ts.lock().await;
                        let (hash, ts) = blocks_hash_ts
                            .get(previous_height as usize)
                            .cloned()
                            .expect("can't get previous block_hash");
                        blocks_hash_ts.truncate(reorged_height as usize);
                        BlockMeta::new(previous_height, hash, ts)
                    };
                    log::info!(
                        "reorg: rolling back to previous block {previous_block_meta:?}, calling store.reorg()"
                    );
                    *last_indexed = Some(previous_block_meta);
                    state
                        .store_blocking(move |db| {
                            db.reorg(reorged_height);
                            Ok(())
                        })
                        .await
                        .unwrap_or_else(|e| error_panic!("reorg failed: {e}"));
                    drop(block_update);
                    state
                        .notify_all_subscriptions(SubscriptionEvent::Reorg)
                        .await;
                    log::info!(
                        "reorg: store.reorg() completed, will re-fetch block at height {reorged_height}"
                    );
                    None
                }
                Ok(ChainStatus::Tip) => {
                    // Signal initial sync completion the first time we hit the tip
                    if let Some(tx) = initial_sync_tx.take() {
                        // Enable reorg data writes here, before the next block is indexed,
                        // rather than in the mempool task that receives the signal.
                        state.store.ibd_finished();
                        let _ = tx.send(());
                        log::info!("Initial block download completed, signaling mempool thread");
                    }
                    sleep(Duration::from_secs(1)).await;
                    None
                }
                Err(e) => {
                    log::warn!("error getting next block {e}, sleeping for 1 second and retrying");
                    sleep(Duration::from_secs(1)).await;
                    None
                }
            }
        }
        None => {
            match client.block_hash(0).await {
                Ok(Some(next)) => {
                    Some(BlockMeta::new(0, next, 0)) // TODO timestamp
                }
                Ok(None) => {
                    log::info!("block hash 0 is not found");
                    sleep(Duration::from_secs(1)).await;
                    None
                }
                Err(e) => {
                    log::warn!("error getting next block {e}, sleeping for 1 second and retrying");
                    sleep(Duration::from_secs(1)).await;
                    None
                }
            }
        }
    }
}

pub async fn index(
    state: Arc<State>,
    client: Client,
    family: Family,
    initial_sync_tx: tokio::sync::oneshot::Sender<()>,
    shutdown_signal: impl Future<Output = ()>,
    logs_rocksdb_stat_every_minutes: u64,
    reorg_data_keep_heights: u32,
) -> Result<(), Error> {
    let db = &state.store;

    let mut last_indexed = state
        .blocks_hash_ts
        .lock()
        .await
        .iter()
        .enumerate()
        .next_back()
        .map(|(height, (hash, ts))| BlockMeta::new(height as u32, *hash, *ts));

    log::info!("last indexed block is: {last_indexed:?}");
    let initial_height = last_indexed.as_ref().map(|b| b.height).unwrap_or(0);

    let mut txs_count = 0u64;
    let mut initial_sync_tx = Some(initial_sync_tx);

    // The store starts in IBD mode on every process start and skips reorg data while in it,
    // but a block indexed without reorg data can never be rolled back. Blocks indexed while
    // catching up after a restart are the ones a reorg is most likely to remove, so leave
    // IBD mode as soon as the block being indexed is within the reorg retention window of
    // the node tip, instead of waiting for the tip itself.
    let mut reorg_data_enabled = false;
    let mut node_tip = node_tip_height(&client).await;
    let mut last_node_tip_refresh = Instant::now();

    let start = Instant::now();
    let mut last_logging = Instant::now();
    let mut last_rocksdb_stats_logging = Instant::now();
    let rocksdb_stats_interval = Duration::from_secs(logs_rocksdb_stat_every_minutes * 60);
    let mut signal = std::pin::pin!(shutdown_signal);

    loop {
        let block_to_index = loop {
            tokio::select! {
                _ = &mut signal => {
                    log::info!("blocks thread received shutdown signal");
                    return Ok(());
                }
                result = get_next_block_to_index(&mut last_indexed, &client, family, &state, &mut initial_sync_tx) => {
                    if let Some(block) = result {
                        break block;
                    }
                }
            }
        };

        if initial_sync_tx.is_none() {
            log::info!(
                "indexing: {} {}",
                block_to_index.height,
                block_to_index.hash
            );
        }

        if initial_sync_tx.is_some() && last_logging.elapsed().as_secs() > 60 {
            let speed =
                (block_to_index.height - initial_height) as f64 / start.elapsed().as_secs() as f64;
            log::info!(
                "{} {speed:.2} blocks/s {txs_count} txs",
                block_to_index.height
            );

            last_logging = Instant::now();
        }

        if !reorg_data_enabled {
            if initial_sync_tx.is_none() {
                // The tip was reached, `ibd_finished` has already been called.
                reorg_data_enabled = true;
            } else {
                if node_tip.is_none()
                    || last_node_tip_refresh.elapsed() >= NODE_TIP_REFRESH_INTERVAL
                {
                    node_tip = node_tip_height(&client).await;
                    last_node_tip_refresh = Instant::now();
                }
                if let Some(tip) = node_tip {
                    if within_reorg_window(tip, block_to_index.height, reorg_data_keep_heights) {
                        log::info!(
                            "block {} is within {} blocks of node tip {}, enabling reorg data writes",
                            block_to_index.height,
                            reorg_data_keep_heights,
                            tip
                        );
                        db.ibd_finished();
                        reorg_data_enabled = true;
                    }
                }
            }
        }

        // Log RocksDB stats at the specified interval (independent of initial sync)
        if last_rocksdb_stats_logging.elapsed() >= rocksdb_stats_interval {
            if let Some(stats) = db.stats() {
                log::info!("RocksDB Stats:\n{stats}");
            }
            last_rocksdb_stats_logging = Instant::now();
        }

        let block = match client.block(block_to_index.hash, family).await {
            Ok(block) => block,
            Err(e) => {
                log::error!("error getting block: {e}");
                sleep(Duration::from_secs(1)).await;
                continue;
            }
        };

        let block_meta = block_to_index.clone();
        // The store is written before `blocks_hash_ts`: readers must see both or neither.
        let block_update = state.begin_block_update();
        let (changed_script_hashes, confirmed_txids) = state
            .store_blocking(move |db| {
                index_block_transactions(db, &block_meta, block.transactions_iter())
            })
            .await
            .unwrap_or_else(|e| error_panic!("error updating db: {e}"));
        txs_count += confirmed_txids.len() as u64;
        state.set_hash_ts(&block_to_index).await;
        drop(block_update);
        // Drop the confirmed txs from the mempool view only now that they are in the db, so that
        // readers looking at the mempool before the db always find them in one of the two.
        // The mempool thread doesn't remove txs missing from the node mempool while the node tip
        // is ahead of the indexed one, so without this they would linger until its next cycle.
        // The mempool thread keeps its own set of tracked txids, not updated here: if this block
        // is reorged out before its next cycle, a tx returning to the node mempool isn't seen as
        // new and is added back one cycle later. Reorgs already leave such txs missing until the
        // mempool thread adds them back, this only extends that rare gap by a cycle.
        state.mempool.lock().await.remove(&confirmed_txids);
        state
            .notify_block_tip_subscriptions(changed_script_hashes)
            .await;

        crate::BLOCKCHAIN_TIP.set(block_to_index.height as i64);
        last_indexed = Some(block_to_index);
    }
}

/// Whether a block at `height` is close enough to `node_tip` that reorg data must be kept
/// for it, i.e. it would still be within the retention window of `reorg_data_keep_heights`
/// recent heights once the tip is reached.
pub(crate) fn within_reorg_window(
    node_tip: u32,
    height: u32,
    reorg_data_keep_heights: u32,
) -> bool {
    node_tip.saturating_sub(height) < reorg_data_keep_heights
}

/// Best-effort read of the node tip height, `None` when it cannot be determined.
///
/// A transient node error yields `None`; it is retried on the next block.
async fn node_tip_height(client: &Client) -> Option<u32> {
    match client.chain_info().await {
        Ok(info) => Some(info.blocks),
        Err(e) => {
            log::warn!("error getting chain info to determine node tip: {e}");
            None
        }
    }
}

/// Indexes the transactions of a block, returning the script hashes whose history changed and
/// the txids of the block transactions, in block order.
fn index_block_transactions<'a>(
    db: &impl Store,
    block_meta: &BlockMeta,
    transactions: impl Iterator<Item = crate::be::TransactionRef<'a>>,
) -> anyhow::Result<(Vec<crate::ScriptHash>, Vec<crate::be::Txid>)> {
    let mut history_map = BTreeMap::new();
    let mut utxo_created = BTreeMap::new();
    let mut utxo_spent = vec![];
    let mut txids = vec![];

    for tx in transactions {
        let txid = tx.txid();
        txids.push(txid);
        for (vout, output) in tx.outputs_iter().enumerate() {
            if !output.skip_utxo() {
                // Use an empty-bytes hash as a placeholder: outputs that are spendable
                // but non-standard (e.g. bare OP_TRUE) won't pass skip_indexing() below,
                // so their real script hash never overwrites this. When spent, the
                // spending tx lands under this dummy hash that no wallet will ever query.
                let outpoint = OutPoint::new(txid, vout as u32);
                utxo_created.insert(outpoint, db.hash(b""));
            }
            if output.skip_indexing() {
                continue;
            }
            let script_hash = db.hash(output.script_pubkey_bytes());
            history_map
                .entry(script_hash)
                .or_insert(vec![])
                .push(TxSeen::new(txid, block_meta.height(), V::Vout(vout as u32)));

            let outpoint = OutPoint::new(txid, vout as u32);
            log::debug!("inserting {outpoint}");
            utxo_created.insert(outpoint, script_hash);
        }

        if !tx.is_coinbase() {
            for (vin, input) in tx.inputs_iter().enumerate() {
                if input.skip_indexing() {
                    continue;
                }
                let previous_output = input.previous_output();
                match utxo_created.remove(&previous_output) {
                    Some(script_hash) => {
                        // also the spending tx must be indexed
                        history_map
                            .entry(script_hash)
                            .or_insert(vec![])
                            .push(TxSeen::new(txid, block_meta.height(), V::Vin(vin as u32)));
                    }
                    None if block_meta.height() == 0 => {
                        // Elements genesis creates the policy asset with an issuance
                        // input backed by a synthetic outpoint, not a preceding UTXO.
                        // Its value depends on the genesis parameters (including the
                        // fedpeg script), so it cannot be identified by a fixed txid.
                        log::debug!("ignoring genesis input {previous_output}");
                    }
                    None => {
                        log::debug!("removing {previous_output}");
                        utxo_spent.push((vin as u32, previous_output, txid));
                    }
                }
            }
        }
    }

    let changed_script_hashes = db.update(block_meta, utxo_spent, history_map, utxo_created)?;
    Ok((changed_script_hashes, txids))
}

#[cfg(test)]
mod indexing_tests {
    use std::str::FromStr;

    use elements::{encode::deserialize, hashes::Hash, BlockHash, Transaction};

    use super::*;
    use crate::{
        be::TransactionRef,
        store::{memory::MemoryStore, Store},
    };

    const CUSTOM_GENESIS_COINBASE: &str = "0100000000010000000000000000000000000000000000000000000000000000000000000000ffffffff2120bc6224b5d6e9c00462bb241cbc3b630c5be97038ed6a0b32c675496b8fceae74ffffffff0101000000000000000000000000000000000000000000000000000000000000000001000000000000000000016a00000000";
    const CUSTOM_GENESIS_ISSUANCE: &str = "010000000001bc6224b5d6e9c00462bb241cbc3b630c5be97038ed6a0b32c675496b8fceae740000008000ffffffff000000000000000000000000000000000000000000000000000000000000000006226e46111a0b59caaf126043eb5bbf28c34f3a5e332a1fc7b2b73cf188910f01000000007d2b7500010000000000000000010167d5ceb159844af010727a9aee019922909228a561236ede23faa8a6787fdc8701000000007d2b750000015100000000";
    const INITIAL_FREE_COINS_SWEEP: &str = "02000000000186832196e41526f82373860b04ffe58c2887315111d7cf7e1dd7bee8c26d5ef30000000000fdffffff020167d5ceb159844af010727a9aee019922909228a561236ede23faa8a6787fdc8701000000007d2b6ea20017a914913aeded70454a1752c64bb1b44577b2c50dbca5870167d5ceb159844af010727a9aee019922909228a561236ede23faa8a6787fdc8701000000000000065e000001000000";

    #[test]
    fn reorg_window() {
        // With a retention of 6 heights, the 6 blocks up to and including the tip are kept.
        assert!(within_reorg_window(100, 100, 6));
        assert!(within_reorg_window(100, 95, 6));
        assert!(!within_reorg_window(100, 94, 6));
        assert!(!within_reorg_window(100, 0, 6));
        // A block past a stale tip is still within the window.
        assert!(within_reorg_window(100, 101, 6));
        // No retention means no reorg data before the tip is reached.
        assert!(!within_reorg_window(100, 100, 0));
        // A short chain gets reorg data from genesis.
        assert!(within_reorg_window(3, 0, 6));
    }

    #[test]
    fn bitcoin_block_txids_in_order() {
        let coinbase = bitcoin::constants::genesis_block(bitcoin::Network::Regtest)
            .txdata
            .remove(0);
        let spend = bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: bitcoin::OutPoint::new(coinbase.compute_txid(), 0),
                ..Default::default()
            }],
            output: coinbase.output.clone(),
        };
        let block_txs = [coinbase, spend];
        let meta = BlockMeta::new(1, BlockHash::all_zeros(), 1_296_688_603);

        let (_, txids) = index_block_transactions(
            &MemoryStore::new(),
            &meta,
            block_txs.iter().map(TransactionRef::Bitcoin),
        )
        .unwrap();

        assert_eq!(
            txids,
            block_txs
                .iter()
                .map(|tx| tx.compute_txid().into())
                .collect::<Vec<crate::be::Txid>>()
        );
    }

    #[test]
    fn custom_genesis_issuance_and_sweep_memory() {
        assert_custom_genesis_issuance_and_sweep(&MemoryStore::new());
    }

    #[cfg(feature = "db")]
    #[test]
    fn custom_genesis_issuance_and_sweep_db() {
        let tempdir = tempfile::TempDir::new().unwrap();
        let store = crate::store::db::DBStore::open(tempdir.path(), 64, true, 6, false).unwrap();
        assert_custom_genesis_issuance_and_sweep(&store);
    }

    fn assert_custom_genesis_issuance_and_sweep(store: &impl Store) {
        let genesis_txs = [
            transaction(CUSTOM_GENESIS_COINBASE),
            transaction(CUSTOM_GENESIS_ISSUANCE),
        ];
        let genesis_meta = BlockMeta::new(
            0,
            BlockHash::from_str("1ce1ce1f2e97552f43f89dc97427cff12ce533491ddc3e9db2d4dc2dd52aef9e")
                .unwrap(),
            1_296_688_602,
        );
        let (_, txids) = index_block_transactions(
            store,
            &genesis_meta,
            genesis_txs.iter().map(TransactionRef::Elements),
        )
        .unwrap();
        assert_eq!(
            txids,
            genesis_txs
                .iter()
                .map(|tx| tx.txid().into())
                .collect::<Vec<crate::be::Txid>>()
        );

        let issuance_outpoint = OutPoint::new(genesis_txs[1].txid().into(), 0);
        let nonstandard_script_hash = store.hash(b"");
        assert_eq!(
            store.get_utxos(&[issuance_outpoint]).unwrap(),
            vec![Some(nonstandard_script_hash)]
        );

        let empty_meta = BlockMeta::new(1, BlockHash::all_zeros(), 1_296_688_603);
        index_block_transactions(store, &empty_meta, std::iter::empty()).unwrap();

        store.ibd_finished();
        let sweep = transaction(INITIAL_FREE_COINS_SWEEP);
        let sweep_meta = BlockMeta::new(2, BlockHash::all_zeros(), 1_296_688_604);
        index_block_transactions(
            store,
            &sweep_meta,
            std::iter::once(TransactionRef::Elements(&sweep)),
        )
        .unwrap();

        let sweep_outpoint = OutPoint::new(sweep.txid().into(), 0);
        let sweep_script_hash = store.hash(sweep.output[0].script_pubkey.as_bytes());
        assert_eq!(
            store
                .get_utxos(&[issuance_outpoint, sweep_outpoint])
                .unwrap(),
            vec![None, Some(sweep_script_hash)]
        );
        assert_eq!(
            store
                .get_history(&[nonstandard_script_hash, sweep_script_hash])
                .unwrap(),
            vec![
                vec![TxSeen::new(
                    sweep.txid().into(),
                    sweep_meta.height(),
                    V::Vin(0)
                )],
                vec![TxSeen::new(
                    sweep.txid().into(),
                    sweep_meta.height(),
                    V::Vout(0)
                )],
            ]
        );

        store.reorg(sweep_meta.height());
        assert_eq!(
            store
                .get_utxos(&[issuance_outpoint, sweep_outpoint])
                .unwrap(),
            vec![Some(nonstandard_script_hash), None]
        );
        assert_eq!(
            store
                .get_history(&[nonstandard_script_hash, sweep_script_hash])
                .unwrap(),
            vec![vec![], vec![]]
        );
    }

    fn transaction(hex: &str) -> Transaction {
        deserialize(&hex_simd::decode_to_vec(hex.as_bytes()).unwrap()).unwrap()
    }
}

#[cfg(test)]
mod reorg_tests {
    use std::{collections::BTreeMap, net::SocketAddr, str::FromStr, sync::Arc};

    use age::x25519::Identity;
    use bitcoin::{NetworkKind, PrivateKey};
    use elements::BlockHash;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    use super::*;
    use crate::{
        server::{Arguments, Network, StateConfig, SubscriptionLimits},
        store::{memory::MemoryStore, AnyStore},
    };

    #[tokio::test]
    async fn test_reorg_truncates_blocks_hash_ts() {
        let state = Arc::new(test_state());
        let hash_0 =
            BlockHash::from_str("0000000000000000000000000000000000000000000000000000000000000000")
                .unwrap();
        let hash_1 =
            BlockHash::from_str("1111111111111111111111111111111111111111111111111111111111111111")
                .unwrap();
        let hash_2 =
            BlockHash::from_str("2222222222222222222222222222222222222222222222222222222222222222")
                .unwrap();

        for meta in [
            BlockMeta::new(0, hash_0, 100),
            BlockMeta::new(1, hash_1, 200),
            BlockMeta::new(2, hash_2, 300),
        ] {
            state.set_hash_ts(&meta).await;
            state
                .store
                .update(&meta, vec![], BTreeMap::new(), BTreeMap::new())
                .unwrap();
        }
        assert_eq!(state.tip_height().await, Some(2));
        assert_eq!(state.tip_hash().await, Some(hash_2));

        let client = reorg_client().await;
        let mut last_indexed = Some(BlockMeta::new(2, hash_2, 300));
        let mut initial_sync_tx = None;

        assert!(get_next_block_to_index(
            &mut last_indexed,
            &client,
            Family::Bitcoin,
            &state,
            &mut initial_sync_tx,
        )
        .await
        .is_none());

        let last_indexed = last_indexed.expect("last indexed block");
        assert_eq!(last_indexed.height, 1);
        assert_eq!(last_indexed.hash, hash_1);
        assert_eq!(last_indexed.timestamp, 200);
        assert_eq!(state.tip_height().await, Some(1));
        assert_eq!(state.tip_hash().await, Some(hash_1));
        assert_eq!(state.block_hash(2).await, None);
    }

    fn test_state() -> State {
        State::new(
            AnyStore::Mem(MemoryStore::new()),
            Identity::generate(),
            PrivateKey::generate(NetworkKind::Test),
            StateConfig {
                max_addresses: 100,
                max_txs_seen: 100,
                descriptor_limits: Default::default(),
                max_derivations_per_request: 1_000,
                cache_control_seconds: 5,
                server_timing: false,
                derivation_cache_capacity: 1000,
                block_txids_cache_capacity: 100,
                reorg_data_keep_heights: 6,
                subscription_limits: SubscriptionLimits {
                    max_active_subscriptions: 100,
                    max_scripts_per_subscription: 100,
                },
            },
        )
        .unwrap()
    }

    async fn reorg_client() -> Client {
        let address = spawn_reorg_server().await;
        Client::new(&Arguments {
            network: Network::BitcoinRegtest,
            node_url: Some(format!("http://{address}")),
            rpc_user_password: Some("user:pass".to_string()),
            request_timeout_seconds: 30,
            ..Default::default()
        })
        .unwrap()
    }

    async fn spawn_reorg_server() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buffer = [0; 1024];
            let _ = stream.read(&mut buffer).await.unwrap();
            stream
                .write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
        });
        address
    }
}
