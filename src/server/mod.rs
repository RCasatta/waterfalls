//! Inside this module everything is needed to run the service providing the waterfalls protocol

#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::indexing_slicing))]

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::be::{DescriptorLimits, DEFAULT_MAX_DESCRIPTOR_KEYS, DEFAULT_MAX_DESCRIPTOR_PATHS};
use crate::fetch::{BackendValidationError, Client};
use crate::inc_connection_error_counter;
use crate::server::connection::{is_write_stall, serve_connection, ConnectionLimits};
use crate::server::preload::headers;
use crate::store::memory::MemoryStore;
use crate::store::AnyStore;
use crate::threads::blocks::blocks_infallible;
use crate::threads::mempool::mempool_sync_infallible;
use crate::threads::zmq::rawtx_listener_infallible;
use age::x25519::Identity;
use bitcoin::{NetworkKind, PrivateKey};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use route::{infallible_metrics_route, infallible_route, too_many_connections_resp};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, Semaphore};

mod connection;
mod derivation_cache;
pub mod encryption;
mod mempool;
pub mod merkle_proof;
pub mod preload;
pub mod route;
pub mod sign;
mod state;
mod subscription;

pub use mempool::Mempool;
pub use state::{State, StateConfig, SubscriptionLimits};
pub(crate) use subscription::SubscriptionEvent;

/// See [`Arguments::max_node_requests`]
const DEFAULT_MAX_NODE_REQUESTS: usize = 8;
/// See [`Arguments::block_txids_cache_capacity`]
const DEFAULT_BLOCK_TXIDS_CACHE_CAPACITY: usize = 100;
const DEFAULT_MAX_TXS_SEEN: usize = 25;
/// See [`Arguments::write_stall_timeout_seconds`]
const DEFAULT_WRITE_STALL_TIMEOUT_SECONDS: u64 = 30;
/// See [`Arguments::max_connections`]
const DEFAULT_MAX_CONNECTIONS: usize = 200;
const DEFAULT_MAX_ACTIVE_SUBSCRIPTIONS: usize = 5_000;
const DEFAULT_MAX_SCRIPTS_PER_SUBSCRIPTION: usize = 2_000;
const DEFAULT_REORG_DATA_KEEP_HEIGHTS: u32 = 6;
const PERIODIC_LOGGING_INTERVAL: Duration = Duration::from_secs(300);
const INITIAL_BACKEND_RETRY_DELAY: Duration = Duration::from_secs(1);
const MAX_BACKEND_RETRY_DELAY: Duration = Duration::from_secs(30);

#[derive(Clone, clap::ValueEnum, Debug, PartialEq, Eq, Copy)]
pub enum Network {
    Liquid,
    LiquidTestnet,
    ElementsRegtest,
    Bitcoin,
    BitcoinTestnet,
    BitcoinTestnet4,
    BitcoinRegtest,
    BitcoinSignet,
}

#[derive(clap::Parser, Clone, Default)]
#[command(author, version, about, long_about = None)]
pub struct Arguments {
    /// network to use, default on liquid mainnet
    #[arg(env, long)]
    pub network: Network,

    /// Address of the rest-enabled node used to fetch data, a default url according to the used network is used if not provided.
    /// Must start with `http://`: waterfalls talks plain HTTP to the node and has no TLS support.
    #[arg(env, long)]
    pub node_url: Option<String>,

    /// Socket address where to listen to serve requests
    #[arg(env, long)]
    pub listen: Option<SocketAddr>,

    /// Socket address of a dedicated listener serving only the prometheus `/metrics` endpoint.
    /// Bind it to a loopback or private interface so metrics stay off the public port.
    /// When unset, `/metrics` is served on the public listener: this is deprecated and a future
    /// release will stop doing it by default.
    #[arg(env, long)]
    pub metrics_listen: Option<SocketAddr>,

    /// Directory where to save the database
    #[cfg(feature = "db")]
    #[arg(env, long)]
    pub db_dir: Option<std::path::PathBuf>,

    /// Allow starting on a database created by a previous release, which uses the legacy script
    /// hash: FxHash with a random 64-bit salt.
    ///
    /// New databases hash scripts with SipHash-2-4 and a random 128-bit key. The script hash is
    /// chosen when the database is created and cannot change without reindexing, so without
    /// this flag a database of a previous release is refused at startup: reindex into a new
    /// `--db-dir` to switch to the keyed script hash. Releases before the keyed script hash
    /// cannot open a database created with it, so such a deployment cannot be rolled back to them.
    #[cfg(feature = "db")]
    #[arg(env, long)]
    pub allow_legacy_script_hash: bool,

    /// An optional age server key to decrypt descriptor query string.
    /// If not provided is randomly generated.
    #[arg(long, env)]
    pub server_key: Option<Identity>,

    /// An optional server private key in WIF format to sign responses using the bitcoin sign message standard (same as `bitcoin-cli signmessage`).
    /// If not provided is randomly generated.
    #[arg(long, env)]
    pub wif_key: Option<PrivateKey>,

    /// File containing the Elements node rpc user and password, separated by ':' (same as the content of the cookie file)
    ///
    /// RPC connection is needed for broadcasting transaction via the `sendrawtransaction` call which is not present in the REST interface.
    /// It's an error if this and `rpc_user_password` are both missing.
    #[arg(long, env)]
    pub rpc_user_password_file: Option<PathBuf>,

    /// Deprecated: Elements node rpc user and password, separated by ':'.
    /// Use `--rpc-user-password-file` instead.
    #[arg(long, env)]
    pub rpc_user_password: Option<String>,

    /// Optional ZMQ endpoint used to subscribe to node raw transaction notifications.
    #[arg(long, env)]
    pub zmq_endpoint: Option<String>,

    /// Maximum number of addresses that can be specified in the query string.
    #[arg(env, long, default_value = "100")]
    pub max_addresses: usize,

    /// Maximum number of TxSeen entries returned for a single script in a page, mempool entries
    /// included. Default is 25.
    #[arg(env, long)]
    pub max_txs_seen: Option<usize>,

    /// Maximum number of paths a descriptor can expand to, for example 2 with `<0;1>`.
    /// Every path is scanned separately. Default is 2.
    #[arg(env, long)]
    pub max_descriptor_paths: Option<usize>,

    /// Maximum number of keys in a descriptor, every key is derived for every index scanned.
    /// Default is 20.
    #[arg(env, long)]
    pub max_descriptor_keys: Option<usize>,

    /// Maximum number of derivation indexes a request can derive, over all the paths of the
    /// descriptor. Indexes already in the derivation cache are not counted. Deriving an index
    /// derives each key of the descriptor, the cost of an index is bounded by
    /// `--max-descriptor-keys`.
    /// Default is `--max-descriptor-paths` times the 1000 indexes scanned per path in a page,
    /// so that a full page fits: 2000 with the default paths.
    #[arg(env, long)]
    pub max_derivations_per_request: Option<usize>,

    /// If true, add CORS headers to responses
    #[arg(env, long)]
    pub add_cors: bool,

    /// Add total server processing time to descriptor endpoint responses using the Server-Timing header
    #[arg(env, long)]
    pub server_timing: bool,

    /// Maximum capacity for the derivation cache
    #[arg(env, long, default_value = "1000000")]
    pub derivation_cache_capacity: usize,

    /// Maximum number of blocks whose txids are cached, to serve `/tx/<txid>/merkle-proof` for
    /// other transactions of the same blocks. Default is 100: at 32 bytes per txid it's about
    /// 13 MB with blocks of 4000 transactions, and about 50 MB at worst. Minimum is 2.
    #[arg(env, long)]
    pub block_txids_cache_capacity: Option<usize>,

    /// Maximum number of concurrently active SSE subscriptions. Default is 5000.
    #[arg(env, long)]
    pub max_active_subscriptions: Option<usize>,

    /// Maximum number of scripts watched by a single SSE subscription. Default is 2000.
    #[arg(env, long)]
    pub max_scripts_per_subscription: Option<usize>,

    /// Interval in minutes to log RocksDB statistics
    #[arg(env, long, default_value = "120")]
    pub logs_rocksdb_stat_every: u64,

    /// Force a manual RocksDB compaction at startup
    #[arg(env, long)]
    pub do_compaction: bool,

    // TODO make rocksdb parameter conditional on feature db
    /// RocksDB point lookup cache size in MB for UTXO and HISTORY column families
    #[arg(env, long, default_value = "128")]
    pub shared_db_cache_mb: u64,

    /// Enable RocksDB statistics collection for detailed metrics
    #[arg(env, long)]
    pub enable_db_statistics: bool,

    /// Cache control duration in seconds for waterfalls endpoints. Set to 0 to disable cache control headers.
    #[arg(env, long, default_value = "5")]
    pub cache_control_seconds: u32,

    /// Timeout in seconds for connect and for HTTP requests to the node. The HTTP handlers give
    /// up on a request to the node after this long in total, retries included, answering 503
    #[arg(env, long, default_value = "30")]
    pub request_timeout_seconds: u64,

    /// Disable HTTP keep-alive connection pooling to the node, forcing a fresh connection per request.
    #[arg(env, long)]
    pub node_disable_conn_pool: bool,

    /// Maximum number of requests the HTTP handlers (`POST /tx`, `/tx/<txid>/...`,
    /// `/block/<hash>/header`, `/fee-estimates`) make to the node at the same time, the others wait.
    /// Default is 8: bitcoind queues 16 RPC requests by default (`-rpcworkqueue`), shared with
    /// block indexing and mempool sync.
    #[arg(env, long)]
    pub max_node_requests: Option<usize>,

    /// Timeout in seconds for reading incoming HTTP request headers (protects against slowloris attacks)
    #[arg(env, long, default_value = "10")]
    pub header_read_timeout_seconds: u64,

    /// Timeout in seconds for a write to a client making no progress: the connection is closed,
    /// freeing the response. Every write making progress resets it, so a slow but steady client
    /// is not cut off. It applies to every connection of the public listener, subscriptions
    /// included. Default is 30.
    #[arg(env, long)]
    pub write_stall_timeout_seconds: Option<u64>,

    /// Maximum number of connections of the public listener served at the same time. A
    /// connection holds its slot for its whole life, sending its responses included, so this
    /// bounds the memory held by responses. A connection over the limit is answered 503 with
    /// `Retry-After: 1` and closed, up to as many as this at the same time, the others are
    /// closed without a response. A connection streaming a subscription gives back its slot,
    /// subscriptions are bounded by `--max-active-subscriptions`. Default is 200.
    #[arg(env, long)]
    pub max_connections: Option<usize>,

    /// Delay in milliseconds between mempool sync cycles. Default is 500.
    #[arg(env, long)]
    pub mempool_sleep_between_cycles_ms: Option<u64>,

    /// Number of recent block heights to keep reorg data for. Older reorg data is automatically deleted. Default is 6.
    /// Reorg data is not written during initial block download, except for blocks within this many heights of the node tip.
    /// What is served about the transactions of a block deeper than this is immutable, unless this is 0
    /// or the store is in memory.
    #[cfg(feature = "db")]
    #[arg(env, long)]
    pub reorg_data_keep_heights: Option<u32>,
}

// We can't automatically derive Debug for Arguments because the server_key and wif_key are sensitive data
impl std::fmt::Debug for Arguments {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut d = f.debug_struct("Arguments");
        let d = d
            .field("network", &self.network)
            .field("node_url", &self.node_url)
            .field("listen", &self.listen)
            .field("metrics_listen", &self.metrics_listen)
            .field(
                "server_key",
                &self.server_key.as_ref().map(|_| "Some(<redacted>)"),
            ) // Show presence without revealing key
            .field(
                "wif_key",
                &self.wif_key.as_ref().map(|_| "Some(<redacted>)"),
            ) // Show presence without revealing key
            .field("rpc_user_password_file", &self.rpc_user_password_file)
            .field(
                "rpc_user_password",
                &self.rpc_user_password.as_ref().map(|_| "Some(<redacted>)"),
            )
            .field("zmq_endpoint", &self.zmq_endpoint)
            .field("max_addresses", &self.max_addresses)
            .field("max_txs_seen", &self.max_txs_seen)
            .field("max_descriptor_paths", &self.max_descriptor_paths)
            .field("max_descriptor_keys", &self.max_descriptor_keys)
            .field(
                "max_derivations_per_request",
                &self.max_derivations_per_request,
            )
            .field("add_cors", &self.add_cors)
            .field("server_timing", &self.server_timing)
            .field("derivation_cache_capacity", &self.derivation_cache_capacity)
            .field(
                "block_txids_cache_capacity",
                &self.block_txids_cache_capacity,
            )
            .field("max_active_subscriptions", &self.max_active_subscriptions)
            .field(
                "max_scripts_per_subscription",
                &self.max_scripts_per_subscription,
            )
            .field("logs_rocksdb_stat_every", &self.logs_rocksdb_stat_every)
            .field("do_compaction", &self.do_compaction)
            .field("shared_db_cache_mb", &self.shared_db_cache_mb)
            .field("enable_db_statistics", &self.enable_db_statistics)
            .field("cache_control_seconds", &self.cache_control_seconds)
            .field("request_timeout_seconds", &self.request_timeout_seconds)
            .field("node_disable_conn_pool", &self.node_disable_conn_pool)
            .field("max_node_requests", &self.max_node_requests)
            .field(
                "header_read_timeout_seconds",
                &self.header_read_timeout_seconds,
            )
            .field("max_connections", &self.max_connections)
            .field(
                "write_stall_timeout_seconds",
                &self.write_stall_timeout_seconds,
            )
            .field(
                "mempool_sleep_between_cycles_ms",
                &self.mempool_sleep_between_cycles_ms,
            );

        #[cfg(feature = "db")]
        let d = d
            .field("db_dir", &self.db_dir)
            .field("allow_legacy_script_hash", &self.allow_legacy_script_hash)
            .field("reorg_data_keep_heights", &self.reorg_data_keep_heights);

        d.finish()
    }
}

impl Arguments {
    fn descriptor_limits(&self) -> DescriptorLimits {
        DescriptorLimits {
            max_paths: self
                .max_descriptor_paths
                .unwrap_or(DEFAULT_MAX_DESCRIPTOR_PATHS),
            max_keys: self
                .max_descriptor_keys
                .unwrap_or(DEFAULT_MAX_DESCRIPTOR_KEYS),
        }
    }

    /// See [`Arguments::max_derivations_per_request`], the default follows the path limit.
    fn max_derivations_per_request(&self) -> usize {
        self.max_derivations_per_request.unwrap_or_else(|| {
            self.descriptor_limits()
                .max_paths
                .saturating_mul(route::MAX_ADDRESSES as usize)
        })
    }

    /// See [`Arguments::block_txids_cache_capacity`].
    fn block_txids_cache_capacity(&self) -> usize {
        self.block_txids_cache_capacity
            .unwrap_or(DEFAULT_BLOCK_TXIDS_CACHE_CAPACITY)
    }

    /// See `Arguments::reorg_data_keep_heights`, which exists only with the `db` feature.
    fn reorg_data_keep_heights(&self) -> u32 {
        #[cfg(feature = "db")]
        if let Some(keep_heights) = self.reorg_data_keep_heights {
            return keep_heights;
        }
        DEFAULT_REORG_DATA_KEEP_HEIGHTS
    }

    /// See [`Arguments::max_node_requests`].
    fn max_node_requests(&self) -> usize {
        self.max_node_requests.unwrap_or(DEFAULT_MAX_NODE_REQUESTS)
    }

    /// See [`Arguments::max_connections`].
    fn max_connections(&self) -> usize {
        self.max_connections.unwrap_or(DEFAULT_MAX_CONNECTIONS)
    }

    /// See [`Arguments::max_txs_seen`].
    fn max_txs_seen(&self) -> usize {
        self.max_txs_seen.unwrap_or(DEFAULT_MAX_TXS_SEEN)
    }

    /// The worst-case memory of the responses being sent, in bytes: every connection sending the
    /// largest descriptor response, every script of every path of its page with a full history.
    fn responses_memory_bound(&self) -> usize {
        self.max_connections()
            .saturating_mul(self.descriptor_limits().max_paths)
            .saturating_mul(route::MAX_ADDRESSES as usize)
            .saturating_mul(self.max_txs_seen())
            .saturating_mul(route::RESPONSE_ENTRY_BYTES)
    }

    /// See [`Arguments::write_stall_timeout_seconds`].
    fn write_stall_timeout(&self) -> Duration {
        Duration::from_secs(
            self.write_stall_timeout_seconds
                .unwrap_or(DEFAULT_WRITE_STALL_TIMEOUT_SECONDS),
        )
    }

    pub fn is_valid(&self) -> Result<(), Error> {
        if self.rpc_user_password_file.is_none() && self.rpc_user_password.is_none() {
            Err(Error::String(
                "You must specify --rpc-user-password-file".to_string(),
            ))
        } else if self
            .node_url
            .as_deref()
            .is_some_and(|url| !url.starts_with("http://"))
        {
            Err(Error::String(
                "--node-url must use the http:// scheme: waterfalls talks plain HTTP to the node and has no TLS support".to_string(),
            ))
        } else if self.max_txs_seen == Some(0) {
            Err(Error::String(
                "Max txs seen must be greater than 0".to_string(),
            ))
        } else if self.max_descriptor_paths == Some(0) {
            Err(Error::String(
                "Max descriptor paths must be greater than 0".to_string(),
            ))
        } else if self.max_descriptor_keys == Some(0) {
            Err(Error::String(
                "Max descriptor keys must be greater than 0".to_string(),
            ))
        } else if self.max_derivations_per_request == Some(0) {
            Err(Error::String(
                "Max derivations per request must be greater than 0".to_string(),
            ))
        } else if self.max_node_requests == Some(0) {
            Err(Error::String(
                "Max node requests must be greater than 0".to_string(),
            ))
        } else if self.block_txids_cache_capacity() < 2 {
            Err(Error::String(
                "Block txids cache capacity must be at least 2".to_string(),
            ))
        } else if self.request_timeout_seconds == 0 {
            Err(Error::String(
                "Request timeout must be greater than 0".to_string(),
            ))
        } else if self.max_connections == Some(0) {
            Err(Error::String(
                "Max connections must be greater than 0".to_string(),
            ))
        } else if self
            .max_connections
            .is_some_and(|max| max > Semaphore::MAX_PERMITS)
        {
            Err(Error::String(format!(
                "Max connections must be at most {}",
                Semaphore::MAX_PERMITS
            )))
        } else if self.write_stall_timeout_seconds == Some(0) {
            Err(Error::String(
                "Write stall timeout must be greater than 0".to_string(),
            ))
        } else if self.mempool_sleep_between_cycles_ms == Some(0) {
            Err(Error::String(
                "Mempool sleep between cycles must be greater than 0".to_string(),
            ))
        } else if self.max_active_subscriptions == Some(0) {
            Err(Error::String(
                "Max active subscriptions must be greater than 0".to_string(),
            ))
        } else if self.max_scripts_per_subscription == Some(0) {
            Err(Error::String(
                "Max scripts per subscription must be greater than 0".to_string(),
            ))
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod argument_tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn server_timing_is_opt_in() {
        let args = Arguments::try_parse_from(["waterfalls", "--network", "liquid"]).unwrap();
        assert!(!args.server_timing);

        let args =
            Arguments::try_parse_from(["waterfalls", "--network", "liquid", "--server-timing"])
                .unwrap();
        assert!(args.server_timing);
    }

    #[cfg(feature = "db")]
    #[test]
    fn legacy_script_hash_is_opt_in() {
        let args = Arguments::try_parse_from(["waterfalls", "--network", "liquid"]).unwrap();
        assert!(!args.allow_legacy_script_hash);

        let args = Arguments::try_parse_from([
            "waterfalls",
            "--network",
            "liquid",
            "--allow-legacy-script-hash",
        ])
        .unwrap();
        assert!(args.allow_legacy_script_hash);
    }

    #[test]
    fn node_url_must_be_plain_http() {
        let base = Arguments {
            rpc_user_password: Some("user:pass".to_string()),
            request_timeout_seconds: 1,
            ..Default::default()
        };
        for (url, ok) in [
            ("http://127.0.0.1:7041", true),
            ("https://node.example:7041", false),
            ("127.0.0.1:7041", false),
        ] {
            let args = Arguments {
                node_url: Some(url.to_string()),
                ..base.clone()
            };
            match args.is_valid() {
                Ok(()) => assert!(ok, "{url} should be rejected"),
                Err(e) => {
                    assert!(!ok, "{url} should be accepted, got {e}");
                    assert!(e.to_string().contains("no TLS support"), "{url}: {e}");
                }
            }
        }
    }

    #[test]
    fn deprecated_rpc_user_password_keeps_node_mode_valid() {
        let args = Arguments {
            rpc_user_password: Some("user:pass".to_string()),
            request_timeout_seconds: 1,
            ..Default::default()
        };

        assert!(args.is_valid().is_ok());
    }

    #[test]
    fn subscription_limits_must_be_non_zero() {
        let valid = Arguments {
            rpc_user_password: Some("user:pass".to_string()),
            request_timeout_seconds: 1,
            ..Default::default()
        };
        assert!(valid.is_valid().is_ok());

        let args = Arguments {
            max_active_subscriptions: Some(0),
            ..valid.clone()
        };
        assert!(args.is_valid().is_err());

        let args = Arguments {
            max_scripts_per_subscription: Some(0),
            ..valid
        };
        assert!(args.is_valid().is_err());
    }

    #[test]
    fn descriptor_limits_must_be_non_zero() {
        let valid = Arguments {
            rpc_user_password: Some("user:pass".to_string()),
            request_timeout_seconds: 1,
            max_descriptor_paths: Some(1),
            max_descriptor_keys: Some(1),
            ..Default::default()
        };
        assert!(valid.is_valid().is_ok());

        let args = Arguments {
            max_descriptor_paths: Some(0),
            ..valid.clone()
        };
        assert!(args.is_valid().is_err());

        let args = Arguments {
            max_descriptor_keys: Some(0),
            ..valid
        };
        assert!(args.is_valid().is_err());
    }

    #[test]
    fn max_derivations_per_request_must_be_non_zero() {
        let valid = Arguments {
            rpc_user_password: Some("user:pass".to_string()),
            request_timeout_seconds: 1,
            max_derivations_per_request: Some(1),
            ..Default::default()
        };
        assert!(valid.is_valid().is_ok());

        let args = Arguments {
            max_derivations_per_request: Some(0),
            ..valid
        };
        assert!(args.is_valid().is_err());
    }

    #[test]
    fn block_txids_cache_capacity_must_be_at_least_two() {
        let valid = Arguments {
            rpc_user_password: Some("user:pass".to_string()),
            request_timeout_seconds: 1,
            ..Default::default()
        };
        assert!(valid.is_valid().is_ok());
        assert_eq!(valid.block_txids_cache_capacity(), 100);

        let args = Arguments {
            block_txids_cache_capacity: Some(2),
            ..valid.clone()
        };
        assert!(args.is_valid().is_ok());
        assert_eq!(args.block_txids_cache_capacity(), 2);

        for capacity in [0, 1] {
            let args = Arguments {
                block_txids_cache_capacity: Some(capacity),
                ..valid.clone()
            };
            assert!(args.is_valid().is_err());
        }
    }

    #[test]
    fn max_node_requests_must_be_non_zero() {
        let valid = Arguments {
            rpc_user_password: Some("user:pass".to_string()),
            request_timeout_seconds: 1,
            ..Default::default()
        };
        assert!(valid.is_valid().is_ok());
        assert_eq!(valid.max_node_requests(), 8);

        let args = Arguments {
            max_node_requests: Some(1),
            ..valid.clone()
        };
        assert!(args.is_valid().is_ok());
        assert_eq!(args.max_node_requests(), 1);

        let args = Arguments {
            max_node_requests: Some(0),
            ..args
        };
        assert!(args.is_valid().is_err());
    }

    #[test]
    fn max_connections_must_be_non_zero() {
        let valid = Arguments {
            rpc_user_password: Some("user:pass".to_string()),
            request_timeout_seconds: 1,
            ..Default::default()
        };
        assert_eq!(valid.max_connections(), 200);

        let args = Arguments {
            max_connections: Some(1),
            ..valid
        };
        assert!(args.is_valid().is_ok());
        assert_eq!(args.max_connections(), 1);

        let args = Arguments {
            max_connections: Some(Semaphore::MAX_PERMITS),
            ..args
        };
        assert!(args.is_valid().is_ok());

        // the connection semaphores cannot have more permits
        let args = Arguments {
            max_connections: Some(Semaphore::MAX_PERMITS + 1),
            ..args
        };
        assert!(args.is_valid().is_err());

        let args = Arguments {
            max_connections: Some(0),
            ..args
        };
        assert!(args.is_valid().is_err());
    }

    #[test]
    fn responses_memory_bound_follows_limits() {
        // 200 connections x 2 paths x 1000 scripts x 25 entries x 200 bytes
        assert_eq!(Arguments::default().responses_memory_bound(), 2_000_000_000);

        let args = Arguments {
            max_connections: Some(10),
            max_descriptor_paths: Some(1),
            max_txs_seen: Some(100),
            ..Default::default()
        };
        assert_eq!(args.responses_memory_bound(), 200_000_000);
    }

    #[test]
    fn write_stall_timeout_must_be_non_zero() {
        let valid = Arguments {
            rpc_user_password: Some("user:pass".to_string()),
            request_timeout_seconds: 1,
            ..Default::default()
        };
        assert_eq!(valid.write_stall_timeout(), Duration::from_secs(30));

        let args = Arguments {
            write_stall_timeout_seconds: Some(1),
            ..valid
        };
        assert!(args.is_valid().is_ok());
        assert_eq!(args.write_stall_timeout(), Duration::from_secs(1));

        let args = Arguments {
            write_stall_timeout_seconds: Some(0),
            ..args
        };
        assert!(args.is_valid().is_err());
    }

    #[test]
    fn max_derivations_per_request_follows_path_limit() {
        // A full page of 1000 indexes of a single key descriptor on every path.
        assert_eq!(Arguments::default().max_derivations_per_request(), 2_000);

        let three_paths = Arguments {
            max_descriptor_paths: Some(3),
            ..Default::default()
        };
        assert_eq!(three_paths.max_derivations_per_request(), 3_000);

        let explicit = Arguments {
            max_derivations_per_request: Some(500),
            ..three_paths
        };
        assert_eq!(explicit.max_derivations_per_request(), 500);
    }
}

impl std::str::FromStr for Network {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "liquid" => Ok(Self::Liquid),
            "liquid-testnet" => Ok(Self::LiquidTestnet),
            "elements-regtest" => Ok(Self::ElementsRegtest),
            "bitcoin" => Ok(Self::Bitcoin),
            "bitcoin-testnet" => Ok(Self::BitcoinTestnet),
            "bitcoin-testnet4" => Ok(Self::BitcoinTestnet4),
            "bitcoin-regtest" => Ok(Self::BitcoinRegtest),
            "bitcoin-signet" => Ok(Self::BitcoinSignet),
            _ => Err(Error::String(format!("Invalid network: {s}"))),
        }
    }
}

impl std::fmt::Display for Network {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Network::Liquid => "liquid",
            Network::LiquidTestnet => "liquid-testnet",
            Network::ElementsRegtest => "elements-regtest",
            Network::Bitcoin => "bitcoin",
            Network::BitcoinTestnet => "bitcoin-testnet",
            Network::BitcoinTestnet4 => "bitcoin-testnet4",
            Network::BitcoinRegtest => "bitcoin-regtest",
            Network::BitcoinSignet => "bitcoin-signet",
        };
        write!(f, "{s}")
    }
}

impl Default for Network {
    fn default() -> Self {
        Self::Liquid
    }
}

impl Network {
    pub fn as_network_kind(&self) -> NetworkKind {
        match self {
            Network::Liquid => NetworkKind::Main,
            _ => NetworkKind::Test,
        }
    }

    pub fn default_node_listen_port(&self) -> u16 {
        match self {
            Network::Liquid => 7041,
            Network::LiquidTestnet => 7039,
            Network::ElementsRegtest => 7043, // TODO: check this
            Network::Bitcoin => 8332,
            Network::BitcoinTestnet => 18332,
            Network::BitcoinTestnet4 => 48332,
            Network::BitcoinRegtest => 18443,
            Network::BitcoinSignet => 38332,
        }
    }

    pub fn default_listen_port(&self) -> u16 {
        match self {
            Network::Liquid => 3100,
            Network::LiquidTestnet => 3101,
            Network::ElementsRegtest => 3102,
            Network::Bitcoin => 3103,
            Network::BitcoinTestnet => 3104,
            Network::BitcoinRegtest => 3105,
            Network::BitcoinSignet => 3106,
            Network::BitcoinTestnet4 => 3107,
        }
    }

    pub(crate) fn node_chain_name(&self) -> &'static str {
        match self {
            Network::Liquid => "liquidv1",
            Network::LiquidTestnet => "liquidtestnet",
            Network::ElementsRegtest => "liquidregtest",
            Network::Bitcoin => "main",
            Network::BitcoinTestnet => "test",
            Network::BitcoinTestnet4 => "testnet4",
            Network::BitcoinRegtest => "regtest",
            Network::BitcoinSignet => "signet",
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    WrongNetwork,
    Other,
    CannotParseHeight,
    InvalidTxid,
    CannotFindTx,
    /// The transaction is in the mempool, or in a block which isn't in the indexed chain.
    TxNotConfirmed,
    InvalidBlockHash,
    CannotFindBlockHeader,
    DBOpen(String),
    CannotLoadEncryptionKey,
    CannotDecrypt,
    CannotEncrypt,
    InvalidTx,
    InvalidOutpoint,
    String(String),
    InvalidDescriptor(String),
    InvalidAddress(String),
    CannotSpecifyBothDescriptorAndAddresses,
    AtLeastOneFieldMandatory,
    NotYetImplemented,
    AddressCannotBeBlinded,
    TooManyAddresses,
    AddressPageRequiresSingleAddress,
    DescriptorMustHaveWildcard,
    UtxoOnlyHistoryTooLarge,
    /// The request needs to derive more indexes than `--max-derivations-per-request`.
    TooManyDerivations,
    Subscription(subscription::SubscriptionError),
    BodyTooLarge,
    BodyReadTimeout,
    CannotEstimateFee,
    /// Blocks kept being indexed while the request was served, so a consistent response could
    /// not be built. Transient: the client should retry.
    BlockchainChanged,
    /// The public listener is already serving `--max-connections` connections. Transient: the
    /// client should retry.
    TooManyConnections,
    /// The node did not answer a request of the handler in time, it may answer 503 while it is
    /// busy or starting. Transient: the client should retry.
    NodeUnavailable,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {}

#[cfg(not(feature = "db"))]
fn get_store(_args: &Arguments) -> Result<AnyStore, Error> {
    Ok(AnyStore::Mem(MemoryStore::new()))
}
#[cfg(feature = "db")]
fn get_store(args: &Arguments) -> Result<AnyStore, Error> {
    use crate::store;

    Ok(match args.db_dir.as_ref() {
        Some(p) => {
            let mut path = p.clone();
            path.push("db");
            path.push(args.network.to_string());
            let db_store = store::db::DBStore::open(
                &path,
                args.shared_db_cache_mb,
                args.enable_db_statistics,
                args.reorg_data_keep_heights(),
                args.allow_legacy_script_hash,
            )
            .map_err(|e| Error::DBOpen(format!("{e:?}")))?;

            // Perform manual compaction if requested
            if args.do_compaction {
                db_store
                    .compact_database()
                    .map_err(|e| Error::DBOpen(format!("Compaction failed: {e:?}")))?;
            }

            AnyStore::Db(db_store)
        }
        None => {
            if args.allow_legacy_script_hash {
                log::warn!("--allow-legacy-script-hash is ignored without --db-dir");
            }
            AnyStore::Mem(MemoryStore::new())
        }
    })
}

pub async fn inner_main(
    args: Arguments,
    shutdown_signal: impl Future<Output = ()>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    log::info!("starting waterfalls with args: {args:?}");

    let startup_client = Client::new(&args)?;
    let mut signal = std::pin::pin!(shutdown_signal);
    if !retry_backend_validation(
        || startup_client.validate_backend(args.network),
        signal.as_mut(),
        INITIAL_BACKEND_RETRY_DELAY,
        MAX_BACKEND_RETRY_DELAY,
    )
    .await?
    {
        log::info!("shutdown signal received while waiting for blockchain backend");
        return Ok(());
    }

    let store = get_store(&args)?;
    let in_memory = matches!(store, AnyStore::Mem(_));

    let key = args.server_key.clone().unwrap_or_else(Identity::generate);

    let network_kind = args.network.as_network_kind();

    if let Some(wif_key) = args.wif_key.as_ref() {
        if wif_key.network != network_kind {
            panic!(
                "WIF key network {:?} does not match network kind {:?}",
                wif_key.network, network_kind
            );
        }
    }

    let wif_key = args
        .wif_key
        .unwrap_or_else(|| PrivateKey::generate(network_kind));

    log::info!(
        "worst-case memory of the responses being sent: {} MB ({} connections x {} descriptor \
         paths x {} scripts x {} entries x {} bytes)",
        args.responses_memory_bound() / 1_000_000,
        args.max_connections(),
        args.descriptor_limits().max_paths,
        route::MAX_ADDRESSES,
        args.max_txs_seen(),
        route::RESPONSE_ENTRY_BYTES,
    );

    let state = Arc::new(State::new(
        store,
        key,
        wif_key,
        StateConfig {
            max_addresses: args.max_addresses,
            max_txs_seen: args.max_txs_seen(),
            descriptor_limits: args.descriptor_limits(),
            max_derivations_per_request: args.max_derivations_per_request(),
            cache_control_seconds: args.cache_control_seconds,
            server_timing: args.server_timing,
            derivation_cache_capacity: args.derivation_cache_capacity,
            block_txids_cache_capacity: args.block_txids_cache_capacity(),
            reorg_data_keep_heights: if in_memory {
                0
            } else {
                args.reorg_data_keep_heights()
            },
            subscription_limits: SubscriptionLimits {
                max_active_subscriptions: args
                    .max_active_subscriptions
                    .unwrap_or(DEFAULT_MAX_ACTIVE_SUBSCRIPTIONS),
                max_scripts_per_subscription: args
                    .max_scripts_per_subscription
                    .unwrap_or(DEFAULT_MAX_SCRIPTS_PER_SUBSCRIPTION),
            },
        },
    )?);

    {
        let state = state.clone();
        headers(state).await?;
    }

    // Create oneshot channel to signal when initial block download is complete
    let (initial_sync_tx, initial_sync_rx) = tokio::sync::oneshot::channel::<()>();

    // Create broadcast channel for shutdown signal
    let (shutdown_tx, _) = tokio::sync::broadcast::channel::<()>(1);
    let header_timeout_aggregation = Arc::new(Mutex::new(HeaderTimeoutAggregation {
        counts: HashMap::new(),
        last_report: Instant::now(),
    }));

    let reorg_data_keep_heights = args.reorg_data_keep_heights();

    let mut h1 = {
        let state = state.clone();
        let client: Client =
            Client::new(&args).unwrap_or_else(|e| error_panic!("Failed to create client: {e}"));
        log::info!(
            "Client for blocks task created, chain info: {:?}",
            client.chain_info().await
        );
        let shutdown_rx = shutdown_tx.subscribe();
        tokio::spawn(async move {
            let shutdown_future = async {
                let mut rx = shutdown_rx;
                let _ = rx.recv().await;
            };
            blocks_infallible(
                state,
                client,
                args.network.into(),
                initial_sync_tx,
                shutdown_future,
                args.logs_rocksdb_stat_every,
                reorg_data_keep_heights,
            )
            .await
        })
    };

    let h2 = {
        let state = state.clone();
        let client =
            Client::new(&args).unwrap_or_else(|e| error_panic!("Failed to create client: {e}"));
        log::info!(
            "Client for mempool task created, chain info: {:?}",
            client.chain_info().await
        );
        let shutdown_rx = shutdown_tx.subscribe();
        tokio::spawn(async move {
            let shutdown_future = async {
                let mut rx = shutdown_rx;
                let _ = rx.recv().await;
            };
            mempool_sync_infallible(
                state,
                client,
                args.network.into(),
                Duration::from_millis(args.mempool_sleep_between_cycles_ms.unwrap_or(500)),
                initial_sync_rx,
                shutdown_future,
            )
            .await
        })
    };

    let h3 = args.zmq_endpoint.clone().map(|endpoint| {
        let state = state.clone();
        let family = args.network.into();
        let shutdown_rx = shutdown_tx.subscribe();
        tokio::spawn(async move {
            let shutdown_future = async {
                let mut rx = shutdown_rx;
                let _ = rx.recv().await;
            };
            rawtx_listener_infallible(state, endpoint, family, shutdown_future).await
        })
    });

    let h4 = {
        let state = state.clone();
        let shutdown_rx = shutdown_tx.subscribe();
        tokio::spawn(async move {
            let shutdown_future = async {
                let mut rx = shutdown_rx;
                let _ = rx.recv().await;
            };
            periodic_logging(state, shutdown_future).await
        })
    };

    let addr = args.listen.unwrap_or(SocketAddr::from((
        [127, 0, 0, 1],
        args.network.default_listen_port(),
    )));
    let h5 = match args.metrics_listen {
        Some(metrics_addr) => {
            log::info!("Serving metrics on http://{metrics_addr}/metrics");
            let metrics_listener = TcpListener::bind(metrics_addr).await?;
            let state = state.clone();
            let header_read_timeout = Duration::from_secs(args.header_read_timeout_seconds);
            let shutdown_rx = shutdown_tx.subscribe();
            Some(tokio::spawn(async move {
                let shutdown_future = async {
                    let mut rx = shutdown_rx;
                    let _ = rx.recv().await;
                };
                serve_metrics(
                    metrics_listener,
                    state,
                    header_read_timeout,
                    shutdown_future,
                )
                .await
            }))
        }
        None => {
            log::warn!(
                "serving /metrics on the public listener is deprecated and will be turned off \
                 by default in a future release, use --metrics-listen"
            );
            None
        }
    };

    log::info!("Starting on http://{addr}");

    let listener = TcpListener::bind(addr).await?;
    let client = Client::new(&args)?;
    log::info!(
        "Client for server tasks created, chain info: {:?}",
        client.chain_info().await
    );
    let client = Arc::new(route::NodeClient::new(
        client,
        args.max_node_requests(),
        Duration::from_secs(args.request_timeout_seconds),
    ));
    let connection_limits = Arc::new(ConnectionLimits {
        header_read_timeout: Duration::from_secs(args.header_read_timeout_seconds),
        write_stall_timeout: args.write_stall_timeout(),
        permits: Arc::new(Semaphore::new(args.max_connections())),
        reject_permits: Arc::new(Semaphore::new(args.max_connections())),
    });
    loop {
        tokio::select! {
            Ok((stream, peer_addr)) = listener.accept() => {
                let state = state.clone();
                let client = client.clone();
                let connection_limits = connection_limits.clone();
                let header_timeout_aggregation = header_timeout_aggregation.clone();

                tokio::task::spawn(async move {
                    let state = &state;
                    let network = args.network;
                    let add_cors = args.add_cors;
                    // when a dedicated metrics listener is configured, keep metrics off the public one
                    let expose_metrics = args.metrics_listen.is_none();
                    let client = &client;

                    let result = serve_connection(
                        stream,
                        &connection_limits,
                        move |req| infallible_route(state, client, req, network, add_cors, expose_metrics),
                        move || too_many_connections_resp(add_cors),
                    )
                    .await;

                    if let Err(err) = result {
                        let msg = format!("{err:?}");
                        if err.is_incomplete_message() {
                            // The client closed the connection before sending a whole request
                            inc_connection_error_counter("incomplete_message");
                            log::debug!("Error serving connection: {msg}");
                        } else if is_write_stall(&err) {
                            // The client stopped reading the response
                            inc_connection_error_counter("write_stall");
                            log::debug!("Closed connection of {peer_addr}: {msg}");
                        } else if msg.contains("HeaderTimeout") {
                            inc_connection_error_counter("header_timeout");
                            let mut aggregation = header_timeout_aggregation.lock().await;
                            *aggregation.counts.entry(peer_addr.ip()).or_insert(0) += 1;
                            report_header_timeouts_if_due(&mut aggregation);
                        } else {
                            log::error!("Error serving connection: {msg}");
                        }
                    }
                });
            },

            _ = signal.as_mut() => {
                log::info!("graceful shutdown signal received");
                // Signal all background tasks to shutdown
                let _ = shutdown_tx.send(());
                // stop the accept loop
                break;
            }

            // The blocks task ends before the shutdown signal only if it panicked. Exit rather
            // than keep serving data that no longer follows the chain, so the process can be
            // restarted.
            result = &mut h1 => {
                let reason = match result {
                    Err(e) => format!("blocks task panicked: {e}"),
                    Ok(()) => "blocks task ended unexpectedly".to_string(),
                };
                log::error!("{reason}, shutting down");
                let _ = shutdown_tx.send(());
                return Err(reason.into());
            }
        }
    }

    h1.await?;
    h2.await?;
    if let Some(h3) = h3 {
        h3.await?;
    }
    h4.await?;
    if let Some(h5) = h5 {
        h5.await?;
    }

    log::info!("shutting down gracefully");
    Ok(())
}

async fn periodic_logging(state: Arc<State>, shutdown_signal: impl Future<Output = ()>) {
    let mut interval = tokio::time::interval(PERIODIC_LOGGING_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    interval.tick().await;
    let mut signal = std::pin::pin!(shutdown_signal);

    loop {
        tokio::select! {
            _ = &mut signal => {
                log::info!("periodic logging task received shutdown signal");
                return;
            }
            _ = interval.tick() => {
                log_periodic_state(&state).await;
            }
        }
    }
}

/// Accept loop of the dedicated metrics listener, see [`Arguments::metrics_listen`]
async fn serve_metrics(
    listener: TcpListener,
    state: Arc<State>,
    header_read_timeout: Duration,
    shutdown_signal: impl Future<Output = ()>,
) {
    let mut signal = std::pin::pin!(shutdown_signal);
    loop {
        tokio::select! {
            Ok((stream, _)) = listener.accept() => {
                let io = TokioIo::new(stream);
                let state = state.clone();
                tokio::task::spawn(async move {
                    let state = &state;
                    let service = service_fn(move |req| infallible_metrics_route(state, req));
                    let result = http1::Builder::new()
                        .timer(TokioTimer::new())
                        .header_read_timeout(header_read_timeout)
                        .serve_connection(io, service)
                        .await;
                    match result {
                        // The header read timeout also closes the keep-alive connections idle
                        // between scrapes, and scrapers may close a connection mid-request.
                        Err(err) if err.is_timeout() || err.is_incomplete_message() => {
                            log::debug!("Metrics connection closed: {err:?}");
                        }
                        Err(err) => log::warn!("Error serving metrics connection: {err:?}"),
                        Ok(()) => {}
                    }
                });
            },
            _ = &mut signal => {
                log::info!("metrics listener received shutdown signal");
                return;
            }
        }
    }
}

async fn retry_backend_validation<Validate, Validation, Shutdown>(
    mut validate: Validate,
    mut shutdown_signal: Pin<&mut Shutdown>,
    initial_delay: Duration,
    max_delay: Duration,
) -> Result<bool, BackendValidationError>
where
    Validate: FnMut() -> Validation,
    Validation: Future<Output = Result<(), BackendValidationError>>,
    Shutdown: Future<Output = ()>,
{
    let mut delay = initial_delay.min(max_delay);
    loop {
        let result = tokio::select! {
            result = validate() => result,
            _ = shutdown_signal.as_mut() => return Ok(false),
        };

        match result {
            Ok(()) => return Ok(true),
            Err(error) if error.is_retryable() => {
                log::warn!("blockchain backend unavailable: {error:#}; retrying in {delay:?}");
            }
            Err(error) => return Err(error),
        }

        tokio::select! {
            _ = tokio::time::sleep(delay) => {}
            _ = shutdown_signal.as_mut() => return Ok(false),
        }
        delay = next_backend_retry_delay(delay, max_delay);
    }
}

fn next_backend_retry_delay(delay: Duration, max_delay: Duration) -> Duration {
    delay.saturating_mul(2).min(max_delay)
}

async fn log_periodic_state(state: &State) {
    let (total_descriptors, top_descriptor_max_used_indexes) =
        state.descriptor_max_used_index_snapshot().await;
    if total_descriptors > 0 {
        let top_descriptor_max_used_indexes: Vec<_> = top_descriptor_max_used_indexes
            .into_iter()
            .map(|(id, index)| (format!("{id:x}"), index))
            .collect();
        log::info!(
            "descriptor max used indexes: total_descriptors={total_descriptors}, top_descriptor_max_used_indexes={top_descriptor_max_used_indexes:?}"
        );
    }
}

fn report_header_timeouts_if_due(aggregation: &mut HeaderTimeoutAggregation) {
    if aggregation.last_report.elapsed() < Duration::from_secs(300) {
        return;
    }

    let counts = std::mem::take(&mut aggregation.counts);
    aggregation.last_report = Instant::now();

    if counts.is_empty() {
        return;
    }

    let total: u64 = counts.values().sum();
    let unique_ips = counts.len();
    let (top_ip, top_count) = counts
        .into_iter()
        .max_by_key(|(_, count)| *count)
        .expect("counts is not empty");

    log::info!(
        "Observed {total} header read timeouts in the last period across {unique_ips} IPs; top source: {top_ip} ({top_count})"
    );
}

struct HeaderTimeoutAggregation {
    counts: HashMap<IpAddr, u64>,
    last_report: Instant,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn transient_backend_failure_is_retried() {
        let attempts = std::sync::atomic::AtomicUsize::new(0);
        let mut shutdown = std::pin::pin!(std::future::pending());

        let ready = retry_backend_validation(
            || {
                let attempt = attempts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                async move {
                    if attempt < 2 {
                        Err(BackendValidationError::unavailable(anyhow::anyhow!(
                            "backend offline"
                        )))
                    } else {
                        Ok(())
                    }
                }
            },
            shutdown.as_mut(),
            Duration::ZERO,
            Duration::ZERO,
        )
        .await
        .unwrap();

        assert!(ready);
        assert_eq!(attempts.load(std::sync::atomic::Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn permanent_backend_failure_is_returned() {
        let attempts = std::sync::atomic::AtomicUsize::new(0);
        let mut shutdown = std::pin::pin!(std::future::pending());

        let err = retry_backend_validation(
            || {
                attempts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                async {
                    Err(BackendValidationError::invalid(anyhow::anyhow!(
                        "bad credentials"
                    )))
                }
            },
            shutdown.as_mut(),
            Duration::ZERO,
            Duration::ZERO,
        )
        .await
        .unwrap_err();

        assert!(!err.is_retryable());
        assert_eq!(attempts.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn shutdown_interrupts_backend_retry_delay() {
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        let mut shutdown_tx = Some(shutdown_tx);
        let mut shutdown = std::pin::pin!(async {
            let _ = shutdown_rx.await;
        });

        let ready = retry_backend_validation(
            || {
                let shutdown_tx = shutdown_tx.take();
                async move {
                    if let Some(shutdown_tx) = shutdown_tx {
                        shutdown_tx.send(()).unwrap();
                    }
                    Err(BackendValidationError::unavailable(anyhow::anyhow!(
                        "backend offline"
                    )))
                }
            },
            shutdown.as_mut(),
            Duration::from_secs(60),
            Duration::from_secs(60),
        )
        .await
        .unwrap();

        assert!(!ready);
    }

    #[test]
    fn backend_retry_delay_uses_capped_exponential_backoff() {
        let maximum = Duration::from_secs(30);

        assert_eq!(
            next_backend_retry_delay(Duration::from_secs(1), maximum),
            Duration::from_secs(2)
        );
        assert_eq!(
            next_backend_retry_delay(Duration::from_secs(16), maximum),
            maximum
        );
        assert_eq!(next_backend_retry_delay(maximum, maximum), maximum);
    }

    #[test]
    fn bitcoin_testnet4_defaults() {
        let network = Network::BitcoinTestnet4;
        assert_eq!(network.default_node_listen_port(), 48332);
        assert_eq!(network.default_listen_port(), 3107);
        assert_eq!(network.node_chain_name(), "testnet4");
    }

    #[test]
    fn test_network_from_str_roundtrip() {
        for network in [
            Network::Liquid,
            Network::LiquidTestnet,
            Network::ElementsRegtest,
            Network::Bitcoin,
            Network::BitcoinTestnet,
            Network::BitcoinTestnet4,
            Network::BitcoinRegtest,
            Network::BitcoinSignet,
        ] {
            let s = network.to_string();
            let parsed: Network = s.parse().unwrap_or_else(|_| panic!("failed to parse {s}"));
            assert_eq!(parsed, network);
        }
    }
}
