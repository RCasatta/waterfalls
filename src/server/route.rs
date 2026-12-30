use crate::{
    be,
    fetch::{Client, TxWithBlock},
    server::{
        derivation_cache::DerivationCache, merkle_proof::MerkleProof, sign::sign_response, Error,
        State,
    },
    store::Store,
    AddressesRequest, DescriptorRequest, Family, LastUsedIndexResponse, TxSeen, WaterfallRequest,
    WaterfallResponse, V,
};
use age::x25519::Identity;
use base64::prelude::{Engine, BASE64_STANDARD_NO_PAD};
use elements::BlockHash;
use futures_util::{stream, StreamExt};
use http_body_util::{combinators::BoxBody, BodyExt, Full, Limited, StreamBody};
use hyper::{
    body::{Body, Bytes, Frame, Incoming},
    header::{self, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE},
    Method, Request, Response, StatusCode,
};
use prometheus::Encoder;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    convert::Infallible,
    hash::{DefaultHasher, Hash, Hasher},
    str::FromStr,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::time::Interval;

use super::{
    connection::SubscriptionStream,
    encryption,
    sign::MsgSigAddress,
    subscription::{SubscriptionError, SubscriptionEvent, SubscriptionId, SubscriptionReceiver},
    Network,
};

/// Check if a string looks like it might be an age-encrypted payload
pub fn is_likely_age_encrypted(s: &str) -> bool {
    // Age-encrypted files start with "age-encryption.org/v1" after base64 decoding
    if let Ok(decoded) = BASE64_STANDARD_NO_PAD.decode(s) {
        let age_header = b"age-encryption.org/v1";
        if decoded.len() >= age_header.len() {
            return decoded.starts_with(age_header);
        }
    }
    false
}

const GAP_LIMIT: u32 = 20;
const MAX_BATCH: u32 = 50;
/// Derivation indexes scanned per path in a page of a descriptor request
pub(crate) const MAX_ADDRESSES: u32 = GAP_LIMIT * MAX_BATCH;
/// Above this many `TxSeen` entries, about 2 MB of JSON, a waterfalls response is encoded and
/// signed on the blocking pool, see [`encode_waterfalls`]
const LARGE_RESPONSE_ENTRIES: usize = 10_000;
/// Approximate size of a `TxSeen` entry in a JSON waterfalls response, to estimate the memory
/// of the responses
pub(crate) const RESPONSE_ENTRY_BYTES: usize = 200;
const MAX_ADDRESS_LENGTH: usize = 100; // max characters for an address (excessive to be conservative)
const MAX_TX_BODY_SIZE: usize = 1024 * 1024; // 1MB limit for transaction broadcast body
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(30); // timeout for reading request body
const FEE_ESTIMATES_TTL: u32 = 30; // cache fee estimates for 30 seconds
const IMMUTABLE_CACHE_CONTROL: &str = "public, max-age=31536000, immutable";
const EXPOSED_HEADERS: &str = "Retry-After, X-Block-Height, X-Block-Hash, X-Block-Time";
const SSE_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
const SSE_KEEPALIVE: &[u8] = b": keepalive\n\n";
/// Attempts of a waterfalls scan before giving up when blocks are indexed while it runs
const SNAPSHOT_ATTEMPTS: usize = 3;
/// Max wait for a block update in progress to finish before starting a waterfalls scan
const BLOCK_UPDATE_WAIT: Duration = Duration::from_secs(2);
const BLOCK_UPDATE_POLL: Duration = Duration::from_millis(10);
const BLOCKCHAIN_CHANGED_RETRY_AFTER_SECONDS: u32 = 1;
/// Longer than for `BlockchainChanged`: a slot frees up only when a subscription ends, and SSE
/// clients reconnecting at once would make a storm of refused subscriptions.
const TOO_MANY_SUBSCRIPTIONS_RETRY_AFTER_SECONDS: u32 = 10;

type RespBody = BoxBody<Bytes, Infallible>;
type Resp = Response<RespBody>;

/// The client of the node used by the HTTP handlers. At most `max_requests` requests are made
/// to the node at the same time, the others wait for a permit: the node queues a limited number
/// of RPC requests, shared with block indexing and mempool sync. See [`NodeClient::within`] for
/// the requests bounded by `deadline`.
pub struct NodeClient {
    client: Client,
    permits: tokio::sync::Semaphore,
    deadline: Duration,
}

/// The client, borrowed while holding a permit
pub struct NodePermit<'a> {
    client: &'a Client,
    _permit: tokio::sync::SemaphorePermit<'a>,
}

impl NodeClient {
    pub fn new(client: Client, max_requests: usize, deadline: Duration) -> Self {
        NodeClient {
            client,
            permits: tokio::sync::Semaphore::new(max_requests),
            deadline,
        }
    }

    /// Waits for a permit, released when the returned value is dropped.
    async fn acquire(&self) -> Result<NodePermit<'_>, Error> {
        let _permit = self
            .permits
            .acquire()
            .await
            .map_err(|e| Error::String(format!("node permits closed: {e}")))?;
        Ok(NodePermit {
            client: &self.client,
            _permit,
        })
    }

    /// Waits for a permit and makes `request` to the node, giving up after the deadline, waiting
    /// for the permit included, with [`Error::NodeUnavailable`]. `Client::tx` and
    /// `Client::block_header` retry for as long as the node answers 503, which is what the
    /// background tasks need, but it would hold the permit of a handler forever, and keep the
    /// requests waiting for one too.
    async fn within<'a, T, F>(&'a self, request: impl FnOnce(&'a Client) -> F) -> Result<T, Error>
    where
        F: std::future::Future<Output = T>,
    {
        let permit_and_request = async {
            let permit = self.acquire().await?;
            Ok(request(permit.client).await)
        };
        tokio::time::timeout(self.deadline, permit_and_request)
            .await
            .unwrap_or(Err(Error::NodeUnavailable))
    }
}

impl std::ops::Deref for NodePermit<'_> {
    type Target = Client;

    fn deref(&self) -> &Client {
        self.client
    }
}

// needed endpoint to make this self-contained for testing, in prod they should probably be never hit cause proxied by nginx
// https://waterfalls.liquidwebwallet.org/liquidtestnet/api/blocks/tip/hash
// https://waterfalls.liquidwebwallet.org/liquidtestnet/api/block/bddf520b05c7552dca87289a035043a5c434133b3d1bb07b255fb1a30592b2d4/header
// https://waterfalls.liquidwebwallet.org/liquidtestnet/api/tx/3fb1f808534a881cc16c10745a2b861c7b33e13cfe2f5bf3fc872fd943d0bfca/raw
// https://waterfalls.liquidwebwallet.org/liquidtestnet/api/block-height/1424507
pub async fn route(
    state: &Arc<State>,
    client: &Arc<NodeClient>,
    req: Request<Incoming>,
    network: Network,
    expose_metrics: bool,
) -> Result<Resp, Error> {
    let is_testnet_or_regtest = !matches!(network, Network::Liquid | Network::Bitcoin);
    log::debug!("---> {req:?}");
    let method = if req.method() == Method::HEAD {
        Method::GET
    } else {
        req.method().clone()
    };
    let res = match (&method, req.uri().path(), req.uri().query()) {
        (&Method::GET, "/v1/server_recipient", None) => {
            str_resp(state.key.to_public().to_string(), StatusCode::OK)
        }
        (&Method::GET, "/v1/server_address", None) => {
            str_resp(state.address().to_string(), StatusCode::OK)
        }
        (&Method::GET, "/v1/waterfalls", Some(query)) => {
            let inputs = parse_query(
                query,
                &state.key,
                is_testnet_or_regtest,
                state.max_addresses,
                network,
                &state.descriptor_limits,
            )?;
            handle_waterfalls_req(state, inputs, WithTip::No, false, network).await
        }
        (&Method::GET, "/v2/waterfalls", Some(query)) => {
            let inputs = parse_query(
                query,
                &state.key,
                is_testnet_or_regtest,
                state.max_addresses,
                network,
                &state.descriptor_limits,
            )?;
            handle_waterfalls_req(state, inputs, WithTip::Hash, false, network).await
        }
        (&Method::GET, "/v3/waterfalls", Some(_)) => {
            str_resp("v3 endpoint removed".to_string(), StatusCode::NOT_FOUND)
        }
        (&Method::GET, "/v1/waterfalls.cbor", Some(query)) => {
            let inputs = parse_query(
                query,
                &state.key,
                is_testnet_or_regtest,
                state.max_addresses,
                network,
                &state.descriptor_limits,
            )?;
            handle_waterfalls_req(state, inputs, WithTip::No, true, network).await
        }
        (&Method::GET, "/v2/waterfalls.cbor", Some(query)) => {
            let inputs = parse_query(
                query,
                &state.key,
                is_testnet_or_regtest,
                state.max_addresses,
                network,
                &state.descriptor_limits,
            )?;
            handle_waterfalls_req(state, inputs, WithTip::Hash, true, network).await
        }
        (&Method::GET, "/v3/waterfalls.cbor", Some(_)) => {
            str_resp("v3 endpoint removed".to_string(), StatusCode::NOT_FOUND)
        }
        (&Method::GET, "/v4/waterfalls", Some(query)) => {
            let inputs = parse_query(
                query,
                &state.key,
                is_testnet_or_regtest,
                state.max_addresses,
                network,
                &state.descriptor_limits,
            )?;
            handle_waterfalls_req(state, inputs, WithTip::All, false, network).await
        }
        (&Method::GET, "/v4/waterfalls.cbor", Some(query)) => {
            let inputs = parse_query(
                query,
                &state.key,
                is_testnet_or_regtest,
                state.max_addresses,
                network,
                &state.descriptor_limits,
            )?;
            handle_waterfalls_req(state, inputs, WithTip::All, true, network).await
        }
        (&Method::GET, "/v1/last_used_index", Some(query)) => {
            let descriptor = parse_descriptor_query(
                query,
                &state.key,
                is_testnet_or_regtest,
                network,
                &state.descriptor_limits,
            )?;
            handle_last_used_index(state, descriptor).await
        }
        (&Method::GET, "/v1/subscribe", Some(query)) => {
            let descriptor = parse_descriptor_query(
                query,
                &state.key,
                is_testnet_or_regtest,
                network,
                &state.descriptor_limits,
            )?;
            handle_subscribe_req(state, descriptor).await
        }
        (&Method::GET, "/v1/time_since_last_block", None) => {
            // this method return the seconds since last block
            // and a static string for a simple freshness check,
            // it consider 10 times the expected interval between blocks to be "strange"

            let ts = state.tip_timestamp().await;
            let (code, s) = match ts {
                Some(ts) => {
                    let now = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map_err(|e| Error::String(e.to_string()))?;
                    let delta = now.as_secs().saturating_sub(ts as u64);
                    let (code, more_or_less) = match network.into() {
                        Family::Elements => {
                            if delta > 600 {
                                (StatusCode::SERVICE_UNAVAILABLE, "more than 10 minutes")
                            } else {
                                (StatusCode::OK, "less than 10 minutes")
                            }
                        }
                        Family::Bitcoin => {
                            if delta > 6000 {
                                (StatusCode::SERVICE_UNAVAILABLE, "more than 100 minutes")
                            } else {
                                (StatusCode::OK, "less than 100 minutes")
                            }
                        }
                    };
                    (
                        code,
                        format!("{delta} seconds since last block, {more_or_less}"),
                    )
                }
                None => (StatusCode::SERVICE_UNAVAILABLE, "unknown".to_string()),
            };
            str_resp(s, code)
        }
        (&Method::GET, "/v1/build_info", None) => {
            let build_info = get_build_info();
            let json =
                serde_json::to_string(&build_info).map_err(|e| Error::String(e.to_string()))?;
            any_resp(
                json.into_bytes(),
                StatusCode::OK,
                Some("application/json"),
                Some(state.cache_control_seconds),
                None,
            )
        }
        (&Method::GET, "/blocks/tip/hash", None) => {
            let block_hash = state.tip_hash().await;
            block_hash_resp(block_hash)
        }
        (&Method::POST, "/tx", None) => {
            let whole_body = tokio::time::timeout(
                BODY_READ_TIMEOUT,
                Limited::new(req.into_body(), MAX_TX_BODY_SIZE).collect(),
            )
            .await
            .map_err(|_| Error::BodyReadTimeout)?
            .map_err(|_| Error::BodyTooLarge)?
            .to_bytes();
            let tx = parse_broadcast_body(&whole_body, network)?;
            let result = client.acquire().await?.broadcast(&tx).await;
            match result {
                Ok(txid) => str_resp(txid.to_string(), StatusCode::OK),
                Err(e) => {
                    log::warn!("broadcast failed: {e:?}");
                    str_resp(e.to_string(), StatusCode::BAD_REQUEST)
                }
            }
        }
        (&Method::GET, "/metrics", None) if expose_metrics => metrics_resp(state).await,
        (&Method::GET, path, None) => {
            let mut s = path.split('/');
            match (s.next(), s.next(), s.next(), s.next(), s.next()) {
                (Some(""), Some("block-height"), Some(v), None, None) => {
                    let height: u32 = v.parse().map_err(|_| Error::CannotParseHeight)?;
                    let block_hash = state.block_hash(height).await;
                    block_hash_resp(block_hash)
                }
                //address/ex1qq6krj23yx9s4xjeas453huxx8azrk942qrxsvh/txs
                (Some(""), Some("address"), Some(addr), Some("txs"), None) => {
                    let addr = be::Address::from_str(addr, network)?;

                    handle_single_address(state, &addr).await
                }

                (Some(""), Some("tx"), Some(v), Some("raw"), None) => {
                    let txid = crate::be::Txid::from_str(v).map_err(|_| Error::InvalidTxid)?;
                    handle_tx_raw(state, client, txid, network.into()).await
                }
                (Some(""), Some("tx"), Some(v), Some("status"), None) => {
                    let txid = crate::be::Txid::from_str(v).map_err(|_| Error::InvalidTxid)?;
                    handle_tx_status(state, client, txid, network.into()).await
                }
                (Some(""), Some("tx"), Some(v), Some("merkle-proof"), None) => {
                    let txid = crate::be::Txid::from_str(v).map_err(|_| Error::InvalidTxid)?;
                    handle_merkle_proof(state, client, txid).await
                }
                (Some(""), Some("block"), Some(v), Some("header"), None) => {
                    let block_hash = BlockHash::from_str(v).map_err(|_| Error::InvalidBlockHash)?;
                    let header = client
                        .within(|node| node.block_header(block_hash, network.into()))
                        .await?
                        .map_err(|e| match e.downcast_ref() {
                            Some(crate::fetch::Error::BlockHeaderNotFound(_, _)) => {
                                Error::CannotFindBlockHeader
                            }
                            _ => {
                                log::warn!("Cannot get block header, error: {e:?}");
                                Error::NodeUnavailable
                            }
                        })?;
                    let result = header.serialize_hex();
                    any_resp(
                        result.into_bytes(),
                        StatusCode::OK,
                        Some("text/plain"),
                        Some(157784630),
                        None,
                    )
                }
                (Some(""), Some("v1"), Some("unspent"), Some(outpoint), None) => {
                    // note this method only considers confirmed utxos
                    // outpoint is of the form txid:vout
                    let outpoint =
                        crate::OutPoint::from_str(outpoint).map_err(|_| Error::InvalidOutpoint)?;
                    let utxos = state
                        .store_blocking(move |db| db.get_utxos(&[outpoint]))
                        .await?;
                    if matches!(utxos.first(), Some(Some(_))) {
                        str_resp("true".to_string(), StatusCode::OK)
                    } else {
                        str_resp("false".to_string(), StatusCode::NOT_FOUND)
                    }
                }
                (Some(""), Some("fee-estimates"), None, None, None) => {
                    {
                        let cached = state.cached_fee_estimates.read().await;
                        if let (ref cache, Some(cache_time)) = *cached {
                            if let Some(max_age) = fee_estimates_max_age(cache_time) {
                                let result = serde_json::to_string(cache)
                                    .map_err(|e| Error::String(e.to_string()))?;
                                return any_resp(
                                    result.into_bytes(),
                                    StatusCode::OK,
                                    Some("application/json"),
                                    Some(max_age),
                                    None,
                                );
                            }
                        }
                    }

                    // The write lock makes a burst of misses one node request: the others wait
                    // for it and find the refreshed cache.
                    let (fee_estimates, max_age) = {
                        let mut cached = state.cached_fee_estimates.write().await;
                        match cached.1.and_then(fee_estimates_max_age) {
                            Some(max_age) => (cached.0.clone(), max_age),
                            None => {
                                let fee_estimates = client
                                    .acquire()
                                    .await?
                                    .fee_estimates()
                                    .await
                                    .map_err(|_| Error::CannotEstimateFee)?;
                                *cached = (fee_estimates.clone(), Some(Instant::now()));
                                (fee_estimates, FEE_ESTIMATES_TTL)
                            }
                        }
                    };

                    let result = serde_json::to_string(&fee_estimates)
                        .map_err(|e| Error::String(e.to_string()))?;
                    any_resp(
                        result.into_bytes(),
                        StatusCode::OK,
                        Some("application/json"),
                        Some(max_age),
                        None,
                    )
                }

                _ => str_resp("endpoint not found".to_string(), StatusCode::NOT_FOUND),
            }
        }

        _ => str_resp("endpoint not found".to_string(), StatusCode::NOT_FOUND),
    };

    if log::log_enabled!(log::Level::Debug) {
        match res.as_ref() {
            Ok(res) => {
                let headers = format!("{:?}", res.headers());
                let contains_binary = headers.contains("application/octet-stream");
                if contains_binary {
                    log::debug!(
                        "<--- status:{} headers:{} body: binary",
                        res.status(),
                        headers,
                    );
                } else {
                    log::debug!("<--- {res:?}");
                };
            }
            Err(e) => {
                log::debug!("<--- {e:?}");
            }
        }
    }
    res
}

fn block_hash_resp(block_hash: Option<elements::BlockHash>) -> Result<Resp, Error> {
    match block_hash {
        Some(h) => str_resp(h.to_string(), StatusCode::OK),
        None => str_resp("cannot find it".to_string(), StatusCode::NOT_FOUND),
    }
}

pub(crate) fn parse_query(
    query: &str,
    key: &Identity,
    is_testnet_or_regtest: bool,
    max_addresses: usize,
    network: Network,
    descriptor_limits: &be::DescriptorLimits,
) -> Result<WaterfallRequest, Error> {
    let mut page = 0u16;
    let mut to_index = 0u32;
    let mut utxo_only = false;
    let mut sign = false;
    let mut descriptor = None;
    let mut addresses = None;

    for (key, value) in form_urlencoded::parse(query.as_bytes()) {
        match key.as_ref() {
            "page" => page = value.parse().unwrap_or(0),
            "to_index" => to_index = value.parse().unwrap_or(0),
            "utxo_only" => utxo_only = value.parse().unwrap_or(false),
            "sign" => sign = value.parse().unwrap_or(false),
            "descriptor" => descriptor = Some(value.into_owned()),
            "addresses" => addresses = Some(value.into_owned()),
            _ => {}
        }
    }

    match (descriptor, addresses) {
        (Some(_), Some(_)) => Err(Error::CannotSpecifyBothDescriptorAndAddresses),
        (Some(desc_str), None) => {
            let desc_str = if is_likely_age_encrypted(&desc_str) {
                encryption::decrypt(&desc_str, key)?
            } else {
                desc_str
            };

            let descriptor =
                be::Descriptor::from_str_with_limits(&desc_str, network, descriptor_limits)?;

            if is_testnet_or_regtest == descriptor.is_mainnet() {
                return Err(Error::WrongNetwork);
            }
            Ok(WaterfallRequest::Descriptor(DescriptorRequest {
                descriptor,
                page,
                to_index,
                utxo_only,
                sign,
            }))
        }
        (None, Some(addresses)) => {
            let comma_count = addresses.matches(',').count();
            if addresses.len() > max_addresses * MAX_ADDRESS_LENGTH || comma_count > max_addresses {
                // early/fast length checks before parsing addresses which is expensive
                return Err(Error::TooManyAddresses);
            }
            let addresses = addresses
                .split(',')
                .map(|e| be::Address::from_str(e, network))
                .collect::<Result<Vec<_>, _>>()?;
            for addr in addresses.iter() {
                addr.ensure_not_blinded()?;
            }
            if addresses.len() > max_addresses {
                return Err(Error::TooManyAddresses);
            }
            if page > 0 && addresses.len() > 1 {
                return Err(Error::AddressPageRequiresSingleAddress);
            }
            Ok(WaterfallRequest::Addresses(AddressesRequest {
                addresses,
                page,
                utxo_only,
                sign,
            }))
        }
        (None, None) => Err(Error::AtLeastOneFieldMandatory),
    }
}

/// Parse query parameters for the last_used_index endpoint (descriptor only)
pub(crate) fn parse_descriptor_query(
    query: &str,
    key: &Identity,
    is_testnet_or_regtest: bool,
    network: Network,
    descriptor_limits: &be::DescriptorLimits,
) -> Result<be::Descriptor, Error> {
    let mut descriptor = None;
    for (key, value) in form_urlencoded::parse(query.as_bytes()) {
        if key == "descriptor" {
            descriptor = Some(value.into_owned());
        }
    }

    let desc_str = descriptor.ok_or(Error::AtLeastOneFieldMandatory)?;

    let desc_str = if is_likely_age_encrypted(&desc_str) {
        encryption::decrypt(&desc_str, key)?
    } else {
        desc_str
    };

    let descriptor = be::Descriptor::from_str_with_limits(&desc_str, network, descriptor_limits)?;

    if !descriptor.has_wildcard() {
        return Err(Error::DescriptorMustHaveWildcard);
    }

    if is_testnet_or_regtest == descriptor.is_mainnet() {
        return Err(Error::WrongNetwork);
    }

    Ok(descriptor)
}

fn str_resp(s: String, status: StatusCode) -> Result<Resp, Error> {
    any_resp(s.into_bytes(), status, Some("text/plain"), None, None)
}

fn immutable_resp(bytes: Vec<u8>, content: &str) -> Result<Resp, Error> {
    let mut response = any_resp(bytes, StatusCode::OK, Some(content), None, None)?;
    response.headers_mut().insert(
        CACHE_CONTROL,
        header::HeaderValue::from_static(IMMUTABLE_CACHE_CONTROL),
    );
    Ok(response)
}

/// Seconds until the fee estimates cached at `cache_time` are refreshed, rounded up so that it is
/// at least 1, or `None` if they are expired.
fn fee_estimates_max_age(cache_time: Instant) -> Option<u32> {
    let left = Duration::from_secs(FEE_ESTIMATES_TTL as u64).checked_sub(cache_time.elapsed())?;
    if left.is_zero() {
        return None;
    }
    // at most FEE_ESTIMATES_TTL, the cast doesn't truncate
    Some(left.as_secs() as u32 + u32::from(left.subsec_nanos() > 0))
}

fn any_resp(
    bytes: Vec<u8>,
    status: StatusCode,
    content: Option<&str>,
    cache: Option<u32>,
    msg_sig_adr: Option<MsgSigAddress>,
) -> Result<Resp, Error> {
    let mut builder = Response::builder().status(status);
    if let Some(content) = content {
        builder = builder.header(CONTENT_TYPE, content)
    }

    // Only add cache control header if cache is Some and not 0
    if let Some(cache_value) = cache {
        if cache_value > 0 {
            builder = builder.header(CACHE_CONTROL, format!("public, max-age={cache_value}"));
        }
    }

    if let Some(msg_sig_adr) = msg_sig_adr {
        builder = builder.header("X-Content-Signature", msg_sig_adr.signature.to_string());
        builder = builder.header("X-Content-Digest", msg_sig_adr.message.to_string());
        builder = builder.header("X-Server-Address", msg_sig_adr.address.to_string());
    }

    builder.body(full_body(bytes)).map_err(|_| Error::Other)
}

fn strip_head_body(mut response: Resp) -> Resp {
    if let Some(content_length) = response.body().size_hint().exact() {
        response.headers_mut().insert(
            CONTENT_LENGTH,
            content_length
                .to_string()
                .parse()
                .expect("content length is a valid header value"),
        );
    }
    *response.body_mut() = empty_body();
    response
}

fn empty_body() -> RespBody {
    BodyExt::boxed(StreamBody::new(stream::empty::<
        Result<Frame<Bytes>, Infallible>,
    >()))
}

fn full_body(bytes: Vec<u8>) -> RespBody {
    Full::new(Bytes::from(bytes))
        .map_err(|never| match never {})
        .boxed()
}

/// Parses the body of `POST /tx`, a transaction in hex.
fn parse_broadcast_body(body: &[u8], network: Network) -> Result<be::Transaction, Error> {
    let tx_hex = std::str::from_utf8(body).map_err(|e| {
        log::debug!("broadcast body is not utf8: {e}");
        Error::InvalidTx
    })?;
    be::Transaction::from_str(tx_hex, network.into()).map_err(|e| {
        log::debug!("cannot parse broadcast body: {e}");
        Error::InvalidTx
    })
}

fn error_resp(status: StatusCode, error: &Error) -> Resp {
    let mut response = Response::new(full_body(error.to_string().into_bytes()));
    *response.status_mut() = status;
    // caches may store a 404 without it, hiding a transaction once it's broadcast or confirmed
    let no_store = header::HeaderValue::from_static("no-store");
    response.headers_mut().insert(CACHE_CONTROL, no_store);
    let retry_after = match error {
        Error::BlockchainChanged | Error::NodeUnavailable | Error::TooManyConnections => {
            Some(BLOCKCHAIN_CHANGED_RETRY_AFTER_SECONDS)
        }
        Error::Subscription(SubscriptionError::TooManySubscriptions) => {
            Some(TOO_MANY_SUBSCRIPTIONS_RETRY_AFTER_SECONDS)
        }
        _ => None,
    };
    if let Some(seconds) = retry_after {
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, header::HeaderValue::from(seconds));
    }
    response
}

fn error_status(error: &Error) -> StatusCode {
    match error {
        Error::CannotDecrypt => StatusCode::UNPROCESSABLE_ENTITY,
        Error::CannotFindTx | Error::TxNotConfirmed | Error::CannotFindBlockHeader => {
            StatusCode::NOT_FOUND
        }
        Error::WrongNetwork
        | Error::CannotParseHeight
        | Error::InvalidTxid
        | Error::InvalidBlockHash
        | Error::InvalidTx
        | Error::InvalidOutpoint
        | Error::InvalidDescriptor(_)
        | Error::InvalidAddress(_)
        | Error::CannotSpecifyBothDescriptorAndAddresses
        | Error::AtLeastOneFieldMandatory
        | Error::AddressCannotBeBlinded
        | Error::TooManyAddresses
        | Error::DescriptorMustHaveWildcard
        | Error::AddressPageRequiresSingleAddress
        | Error::UtxoOnlyHistoryTooLarge
        | Error::TooManyDerivations
        | Error::Subscription(SubscriptionError::Empty | SubscriptionError::TooManyScripts) => {
            StatusCode::BAD_REQUEST
        }
        // The limit is on all the active subscriptions, not on the client: it may free up
        Error::Subscription(SubscriptionError::TooManySubscriptions) => {
            StatusCode::SERVICE_UNAVAILABLE
        }
        Error::BodyTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        Error::BodyReadTimeout => StatusCode::REQUEST_TIMEOUT,
        Error::BlockchainChanged | Error::NodeUnavailable | Error::TooManyConnections => {
            StatusCode::SERVICE_UNAVAILABLE
        }
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

/// The error for a failure of the node looking for the block of a transaction.
fn tx_block_error(txid: crate::be::Txid, e: anyhow::Error) -> Error {
    match e.downcast_ref() {
        Some(crate::fetch::Error::TxNotFound(_, _)) => Error::CannotFindTx,
        _ => {
            log::warn!("Cannot get the block of tx {txid}, error: {e:?}");
            Error::NodeUnavailable
        }
    }
}

/// Response with data that only a reorg of its block can change: immutable if the block is too deep
/// for that, see [`State::is_final`].
fn confirmed_json_resp(state: &State, json: String, is_final: bool) -> Result<Resp, Error> {
    let (body, content) = (json.into_bytes(), "application/json");
    if is_final {
        return immutable_resp(body, content);
    }
    let cache = Some(state.cache_control_seconds);
    any_resp(body, StatusCode::OK, Some(content), cache, None)
}

/// The raw transaction, with its block in the headers if it's final. Otherwise the client has to ask
/// for the status, and the response is cached for a short time to not hide the headers later.
async fn handle_tx_raw(
    state: &Arc<State>,
    client: &NodeClient,
    txid: crate::be::Txid,
    family: Family,
) -> Result<Resp, Error> {
    let TxWithBlock { tx, block } = client
        .within(|node| node.tx_with_block(txid, family))
        .await?
        .map_err(|e| {
            log::warn!("Cannot find tx, is the node running and txindex=1 ? error: {e:?}");
            // a failing node must not be reported as a tx that does not exist
            match e.downcast_ref() {
                Some(crate::fetch::Error::TxNotFound(_, _)) => Error::CannotFindTx,
                _ => Error::NodeUnavailable,
            }
        })?;
    let height = match &block {
        Some(b) => state.final_height(b.hash, b.confirmations).await,
        None => None,
    };

    let (body, content) = (tx.serialize(), "application/octet-stream");
    let (Some(height), Some(block)) = (height, block) else {
        let cache = Some(state.cache_control_seconds);
        return any_resp(body, StatusCode::OK, Some(content), cache, None);
    };
    // Transaction URLs are treated as content-addressed by txid. The txid does not commit to
    // witness data, but we intentionally disregard that distinction for caching purposes.
    let mut response = immutable_resp(body, content)?;
    let hash = header::HeaderValue::from_str(&block.hash.to_string());
    let headers = response.headers_mut();
    headers.insert("X-Block-Height", height.into());
    headers.insert("X-Block-Hash", hash.map_err(|_| Error::Other)?);
    // not the indexed time, which is missing for the genesis block
    headers.insert("X-Block-Time", block.time.into());
    Ok(response)
}

async fn handle_tx_status(
    state: &Arc<State>,
    client: &NodeClient,
    txid: crate::be::Txid,
    family: Family,
) -> Result<Resp, Error> {
    /// In the format of the Esplora API
    #[derive(Serialize, Default)]
    struct TxStatus {
        confirmed: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        block_height: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        block_hash: Option<BlockHash>,
        #[serde(skip_serializing_if = "Option::is_none")]
        block_time: Option<u32>,
    }

    // a single `within`, to have one permit and one deadline for all the requests
    let block = client
        .within(|node| async move {
            let mut stale = None;
            loop {
                let Some(block_hash) = node.tx_block_hash(txid).await? else {
                    return Ok(None);
                };
                if let Some(header) = node.block_header_json(block_hash, family).await? {
                    return Ok::<_, anyhow::Error>(Some(header));
                }
                // The block is stale. If it was reorged out between the two requests, the
                // transaction may be in the mempool or in another block now, so ask again. If the
                // block is the same it's a coinbase, or a transaction conflicting with the chain.
                if stale == Some(block_hash) {
                    let source = format!("stale block {block_hash}");
                    return Err(crate::fetch::Error::TxNotFound(source, txid).into());
                }
                stale = Some(block_hash);
            }
        })
        .await?
        .map_err(|e| tx_block_error(txid, e))?;

    // A block not indexed yet is not reported, to never return a height above the tip of the server
    let is_final = match &block {
        Some(b) => state.is_final(b.height, b.hash).await,
        None => None,
    };
    let status = match block {
        Some(b) if is_final.is_some() => TxStatus {
            confirmed: true,
            block_height: Some(b.height),
            block_hash: Some(b.hash),
            block_time: Some(b.time),
        },
        _ => TxStatus::default(),
    };
    let json = serde_json::to_string(&status).map_err(|e| Error::String(e.to_string()))?;
    match is_final {
        Some(is_final) => confirmed_json_resp(state, json, is_final),
        None => {
            let content = Some("application/json");
            let mut response = any_resp(json.into_bytes(), StatusCode::OK, content, None, None)?;
            // a cached response would hide the confirmation, or the eviction from the mempool
            let no_store = header::HeaderValue::from_static("no-store");
            response.headers_mut().insert(CACHE_CONTROL, no_store);
            Ok(response)
        }
    }
}

async fn handle_merkle_proof(
    state: &Arc<State>,
    client: &NodeClient,
    txid: crate::be::Txid,
) -> Result<Resp, Error> {
    // a single `within`, to have one permit and one deadline for both the requests
    let block = client
        .within(|node| async move {
            let Some(block_hash) = node.tx_block_hash(txid).await? else {
                return Ok(None);
            };
            let cached = state.block_txids_cache.lock().await.get(&block_hash);
            let block = match cached {
                Some(block) => block,
                None => {
                    let block = Arc::new(node.block_txids(block_hash).await?);
                    // caching it would keep failing the retries once the node recovers
                    anyhow::ensure!(block.tx.contains(&txid), "not in its block {block_hash}");
                    let mut cache = state.block_txids_cache.lock().await;
                    cache.add(block_hash, block.clone());
                    block
                }
            };
            Ok::<_, anyhow::Error>(Some((block_hash, block)))
        })
        .await?
        .map_err(|e| tx_block_error(txid, e))?;
    let (block_hash, block) = block.ok_or(Error::TxNotConfirmed)?;

    // The node may be ahead of the index, or return the stale block of a coinbase reorged out.
    // Cached blocks may have become stale too.
    let is_final = state
        .is_final(block.height, block_hash)
        .await
        .ok_or(Error::TxNotConfirmed)?;

    let proof = MerkleProof::new(&block, &txid).ok_or_else(|| {
        log::error!("tx {txid} is not in its block {block_hash}");
        Error::NodeUnavailable
    })?;
    let json = serde_json::to_string(&proof).map_err(|e| Error::String(e.to_string()))?;
    confirmed_json_resp(state, json, is_final)
}

async fn handle_single_address(state: &Arc<State>, address: &be::Address) -> Result<Resp, Error> {
    #[derive(Serialize)]
    struct EsploraTx {
        txid: crate::be::Txid,
        status: Status,
    }

    #[derive(Serialize)]
    struct Status {
        block_height: Option<i32>,
        block_hash: Option<BlockHash>,
    }

    let script_pubkey = address.script_pubkey();

    let script_hash = [state.store.hash(script_pubkey.as_bytes())];
    // Read in a block snapshot, so that every confirmed entry has its block hash.
    let result = with_block_snapshot(state, || async move {
        // TODO add pagination for `/address/:address/txs`; for now we only return the first capped page.
        let mut seen = Vec::with_capacity(1);
        find_scripts(state, &mut seen, script_hash.to_vec(), 0).await?;
        let mut result: Vec<_> = seen
            .into_iter()
            .flatten()
            .map(|e| EsploraTx {
                txid: e.txid,
                status: Status {
                    // the mempool entries have height 0
                    block_height: Some(if e.height == 0 { -1 } else { e.height as i32 }),
                    block_hash: None,
                },
            })
            .collect();

        {
            let blocks_hash_ts = state.blocks_hash_ts.lock().await;
            for esplora_tx in result.iter_mut() {
                if let Some(h) = esplora_tx.status.block_height {
                    if h > 0 {
                        if let Some((block_hash, _)) = blocks_hash_ts.get(h as usize) {
                            esplora_tx.status.block_hash = Some(*block_hash)
                        }
                    }
                }
            }
        }
        Ok(result)
    })
    .await?;

    any_resp(
        serde_json::to_vec(&result).expect("does not contain a map with non-string keys"),
        hyper::StatusCode::OK,
        Some("application/json"),
        Some(state.cache_control_seconds),
        None,
    )
}

#[derive(Clone, Copy)]
enum WithTip {
    No,
    Hash,
    All,
}

async fn handle_waterfalls_req(
    state: &Arc<State>,
    inputs: WaterfallRequest,
    with_tip: WithTip,
    cbor: bool,
    network: Network,
) -> Result<Resp, Error> {
    let start = Instant::now();
    let is_descriptor = inputs.descriptor().is_some();
    let page = inputs.page();
    let sign = inputs.sign();

    // TODO add label with batches?
    let timer = crate::WATERFALLS_HISTOGRAM
        .with_label_values(&["all"])
        .start_timer();

    let id = match &inputs {
        WaterfallRequest::Descriptor(DescriptorRequest {
            descriptor,
            page,
            to_index,
            utxo_only,
            ..
        }) => {
            let id = string_hash(&descriptor.normalized_id_string());
            state.record_descriptor_access(id).await;
            if *page != 0 || *to_index != 0 || *utxo_only {
                log::info!("{id:x}: page={page}, to_index={to_index}, utxo_only={utxo_only}");
            }
            id
        }
        WaterfallRequest::Addresses(AddressesRequest {
            addresses,
            page,
            utxo_only,
            ..
        }) => {
            if *utxo_only && *page > 0 {
                return Err(Error::UtxoOnlyHistoryTooLarge);
            }
            string_hash(&format!("{addresses:?}"))
        }
    };

    let WaterfallsScan {
        map,
        has_more,
        tip_hash,
        tip_meta,
        derivations_duration,
    } = with_block_snapshot(state, || scan_waterfalls(state, &inputs, with_tip, network)).await?;

    let elements: usize = map.values().map(|v| v.len()).sum();
    let entries: usize = map.values().flatten().map(|v| v.len()).sum();

    let waterfall_response = WaterfallResponse {
        txs_seen: map,
        page,
        tip: tip_hash,
        tip_meta,
        has_more: if has_more.is_empty() {
            None
        } else {
            Some(has_more)
        },
    };
    let content = if cbor {
        "application/cbor"
    } else {
        "application/json"
    };
    let (result, m) = encode_waterfalls(state, waterfall_response, entries, cbor, sign).await?;

    log::info!(
        "{id:x}: {elements} elements, elapsed: {:.2?} ({:.2?} derivations)",
        start.elapsed(),
        derivations_duration
    );
    crate::WATERFALLS_COUNTER.inc();
    timer.observe_duration();

    let mut response = any_resp(
        result,
        hyper::StatusCode::OK,
        Some(content),
        Some(state.cache_control_seconds),
        m,
    )?;
    if state.server_timing && is_descriptor {
        add_server_timing_header(&mut response, start.elapsed())?;
    }
    Ok(response)
}

/// Encodes `response` in CBOR or JSON, and signs it if `sign`.
///
/// A response with more than [`LARGE_RESPONSE_ENTRIES`] entries takes milliseconds to encode
/// and sign, which would keep an async worker from serving the other requests meanwhile: it is
/// done on the blocking pool. Smaller responses are encoded inline, where the thread hop costs
/// more than it saves.
///
/// If the request is dropped meanwhile, for example because the client disconnected, the
/// blocking task still runs to the end, a few milliseconds.
async fn encode_waterfalls(
    state: &Arc<State>,
    response: WaterfallResponse,
    entries: usize,
    cbor: bool,
    sign: bool,
) -> Result<(Vec<u8>, Option<MsgSigAddress>), Error> {
    if entries <= LARGE_RESPONSE_ENTRIES {
        return Ok(encode_and_sign(state, &response, cbor, sign));
    }
    let state = Arc::clone(state);
    tokio::task::spawn_blocking(move || encode_and_sign(&state, &response, cbor, sign))
        .await
        .map_err(|e| {
            log::error!("encoding task failed: {e}");
            Error::String(format!("encoding task failed: {e}"))
        })
}

fn encode_and_sign(
    state: &State,
    response: &WaterfallResponse,
    cbor: bool,
    sign: bool,
) -> (Vec<u8>, Option<MsgSigAddress>) {
    let result = if cbor {
        let mut bytes = Vec::new();
        minicbor::encode(response, &mut bytes).expect("writing to a Vec cannot fail");
        bytes
    } else {
        serde_json::to_vec(response).expect("does not contain a map with non-string keys")
    };
    let m = sign.then(|| {
        sign_response(&state.secp, &state.wif_key, &result).to_msg_sig_address(state.address())
    });
    (result, m)
}

/// Reads the history, the tip and the block hashes needed by a waterfalls response.
///
/// It must run inside [`with_block_snapshot`] so that all of them come from the same indexed
/// blocks. It may then run more than once per request: its side effects (the max used index
/// of the descriptor and the subscription expansion) are idempotent, so this is harmless.
async fn scan_waterfalls(
    state: &Arc<State>,
    inputs: &WaterfallRequest,
    with_tip: WithTip,
    network: Network,
) -> Result<WaterfallsScan, Error> {
    let mut derivations_duration = Duration::from_secs(0);
    let mut budget = DerivationBudget::new(state.max_derivations_per_request);
    let mut map = BTreeMap::new();
    let mut has_more = Vec::new();
    let utxo_only_req;

    match inputs {
        WaterfallRequest::Descriptor(DescriptorRequest {
            descriptor,
            page,
            to_index,
            utxo_only,
            ..
        }) => {
            let (page, to_index, utxo_only) = (*page, *to_index, *utxo_only);
            utxo_only_req = utxo_only;
            for desc in descriptor.clone().into_single_descriptors()?.iter() {
                let single_descriptor_id = string_hash(&desc.normalized_id_string());
                let is_single_address = !desc.has_wildcard();
                let mut result = Vec::with_capacity(GAP_LIMIT as usize); // At least
                for batch in 0..MAX_BATCH {
                    let batch_start = batch * GAP_LIMIT + page as u32 * MAX_ADDRESSES;
                    let (scripts, batch_derivations_duration) = derive_script_hashes_batch(
                        state,
                        desc,
                        batch_start,
                        GAP_LIMIT,
                        &mut budget,
                    )
                    .await?;
                    derivations_duration += batch_derivations_duration;

                    let find_result = find_scripts(state, &mut result, scripts, 0).await?;
                    let max_used_index = find_result
                        .max_used_offset
                        .map(|offset| batch_start + offset);
                    state
                        .record_descriptor_scan_max_used_index(single_descriptor_id, max_used_index)
                        .await;
                    if utxo_only && find_result.has_more.iter().any(|has_more| *has_more) {
                        return Err(Error::UtxoOnlyHistoryTooLarge);
                    }
                    for (i, has_more_for_script) in find_result.has_more.iter().enumerate() {
                        if *has_more_for_script {
                            let derivation_index = batch_start + i as u32;
                            // TODO handle truncated non-address descriptors better. For now we
                            // return a sentinel string instead of failing the whole request.
                            let has_more_entry =
                                match desc.address_at_derivation_index(derivation_index, network) {
                                    Ok(address) => address.to_string(),
                                    Err(_) => format!("non_address_script:{derivation_index}"),
                                };
                            has_more.push(has_more_entry);
                        }
                    }

                    if (find_result.is_last && batch_start + GAP_LIMIT >= to_index)
                        || is_single_address
                    {
                        break;
                    }
                }
                if !is_single_address {
                    expand_subscriptions(state, desc, single_descriptor_id, &mut budget).await?;
                }
                if utxo_only {
                    filter_utxo_only(state, &mut result).await?;
                }
                map.insert(desc.to_string(), result);
            }
        }
        WaterfallRequest::Addresses(AddressesRequest {
            addresses,
            page,
            utxo_only,
            ..
        }) => {
            let utxo_only = *utxo_only;
            utxo_only_req = utxo_only;
            let mut scripts = Vec::with_capacity(addresses.len());
            for addr in addresses.iter() {
                scripts.push(state.store.hash(addr.script_pubkey().as_bytes()));
            }
            let mut result = Vec::with_capacity(addresses.len());
            let page = if addresses.len() == 1 {
                *page as usize
            } else {
                0
            };
            let find_result = find_scripts(state, &mut result, scripts, page).await?;
            if utxo_only && find_result.has_more.iter().any(|has_more| *has_more) {
                return Err(Error::UtxoOnlyHistoryTooLarge);
            }
            if utxo_only {
                filter_utxo_only(state, &mut result).await?;
            }
            for (addr, has_more_for_addr) in addresses.iter().zip(find_result.has_more.iter()) {
                if *has_more_for_addr {
                    has_more.push(addr.to_string());
                }
            }
            map.insert("addresses".to_string(), result);
        }
    };

    // enrich with block hashes and timestamps
    // remove v if it's a full history scan
    {
        let blocks_hash_ts = state.blocks_hash_ts.lock().await;
        for v in map.values_mut() {
            for tx_seens in v.iter_mut() {
                for tx_seen in tx_seens.iter_mut() {
                    if tx_seen.height > 0 {
                        // unconfirmed has height 0, we don't want to map those to the genesis block
                        if let Some((hash, ts)) = blocks_hash_ts.get(tx_seen.height as usize) {
                            tx_seen.block_hash = Some(*hash);
                            tx_seen.block_timestamp = Some(*ts);
                        }

                        if !utxo_only_req {
                            // setting v to undefined avoids to serialize it since is not needed for full history scan
                            tx_seen.v = V::Undefined;
                        }
                    }
                }
            }
        }
    }

    let (tip_hash, tip_meta) = match with_tip {
        WithTip::No => (None, None),
        WithTip::Hash => (state.tip_hash().await, None),
        WithTip::All => match state.tip().await {
            Some(tip) => (None, Some(tip)),
            None => (None, None),
        },
    };

    Ok(WaterfallsScan {
        map,
        has_more,
        tip_hash,
        tip_meta,
        derivations_duration,
    })
}

/// Runs `read` so that everything it reads comes from the same indexed blocks.
///
/// The store and the in-memory block hashes are updated separately while a block is indexed or
/// reorged, so a read overlapping an update could mix data from before and after it. Such a
/// read is detected with [`State::block_update_seq`] and attempted again, up to
/// `SNAPSHOT_ATTEMPTS` times, before giving up with [`Error::BlockchainChanged`].
/// An error from an overlapping read is discarded too, since it may come from mixed data.
async fn with_block_snapshot<T, F, Fut>(state: &State, mut read: F) -> Result<T, Error>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, Error>>,
{
    for attempt in 1..=SNAPSHOT_ATTEMPTS {
        let seq = wait_block_update_done(state).await?;
        let result = read().await;
        if state.block_update_seq() == seq {
            return result;
        }
        log::info!("blocks changed during a read, attempt {attempt}/{SNAPSHOT_ATTEMPTS}");
    }
    log::warn!("blocks changed during {SNAPSHOT_ATTEMPTS} reads, giving up");
    Err(Error::BlockchainChanged)
}

/// Waits for a block update in progress to finish, returning the block update counter.
async fn wait_block_update_done(state: &State) -> Result<u64, Error> {
    let deadline = Instant::now() + BLOCK_UPDATE_WAIT;
    loop {
        let seq = state.block_update_seq();
        if seq % 2 == 0 {
            return Ok(seq);
        }
        if Instant::now() >= deadline {
            log::warn!("block update still in progress after {BLOCK_UPDATE_WAIT:?}");
            return Err(Error::BlockchainChanged);
        }
        tokio::time::sleep(BLOCK_UPDATE_POLL).await;
    }
}

fn add_server_timing_header(response: &mut Resp, duration: Duration) -> Result<(), Error> {
    let duration_ms = duration.as_secs_f64() * 1_000.0;
    let value = format!("total;dur={duration_ms:.3}")
        .parse()
        .map_err(|_| Error::Other)?;
    response.headers_mut().insert("server-timing", value);
    Ok(())
}

/// Handle the last_used_index endpoint request
///
/// This endpoint efficiently finds the highest derivation index that has been used
/// for both external and internal chains, without returning transaction data.
async fn handle_last_used_index(
    state: &Arc<State>,
    descriptor: be::Descriptor,
) -> Result<Resp, Error> {
    let start = Instant::now();
    let id = string_hash(&descriptor.normalized_id_string());
    state.record_descriptor_access(id).await;

    let timer = crate::WATERFALLS_HISTOGRAM
        .with_label_values(&["last_used_index"])
        .start_timer();

    let mut external_last_used: Option<u32> = None;
    let mut internal_last_used: Option<u32> = None;
    let mut budget = DerivationBudget::new(state.max_derivations_per_request);

    for desc in descriptor.into_single_descriptors()?.iter() {
        // Determine if this is external (0/*) or internal (1/*) chain
        let is_internal = desc.to_string().contains("/1/*");

        // we don't need to check for no wildcard, since parse_descriptor_query guarantees we have wildcard

        let mut last_used_for_chain: Option<u32> = None;

        for batch in 0..MAX_BATCH {
            let batch_start = batch * GAP_LIMIT;
            let (scripts, _) =
                derive_script_hashes_batch(state, desc, batch_start, GAP_LIMIT, &mut budget)
                    .await?;

            // Check which scripts have history (either confirmed or mempool), the mempool is
            // read before the db, see `find_scripts`.
            let seen_mempool = state.mempool.lock().await.has_seen(&scripts);
            let seen_blockchain = state
                .store_blocking(move |db| db.has_history(&scripts))
                .await?;

            // Find the max index with activity in this batch
            let mut batch_has_activity = false;
            for (i, (conf, unconf)) in seen_blockchain.iter().zip(seen_mempool.iter()).enumerate() {
                if *conf || *unconf {
                    last_used_for_chain = Some(batch_start + i as u32);
                    batch_has_activity = true;
                }
            }

            // If no activity in this batch and we've checked at least GAP_LIMIT addresses, stop
            if !batch_has_activity {
                break;
            }
        }

        if is_internal {
            internal_last_used = last_used_for_chain;
        } else {
            external_last_used = last_used_for_chain;
        }
    }

    let tip_hash = state.tip_hash().await;

    let response = LastUsedIndexResponse {
        external: external_last_used,
        internal: internal_last_used,
        tip: tip_hash,
    };

    let result = serde_json::to_vec(&response).expect("serialization cannot fail");

    log::info!(
        "{id:x}: last_used_index external={:?} internal={:?}, elapsed: {:.2?}",
        external_last_used,
        internal_last_used,
        start.elapsed()
    );
    crate::WATERFALLS_COUNTER.inc();
    timer.observe_duration();

    any_resp(
        result,
        hyper::StatusCode::OK,
        Some("application/json"),
        Some(state.cache_control_seconds),
        None,
    )
}

async fn filter_utxo_only(state: &Arc<State>, result: &mut [Vec<TxSeen>]) -> Result<(), Error> {
    let outpoints = result
        .iter()
        .flat_map(|e| e.iter().filter_map(|f| f.outpoint()))
        .collect::<Vec<_>>();
    let (outpoints, utxos) = state
        .store_blocking(move |db| {
            let utxos = db.get_utxos(&outpoints)?;
            Ok((outpoints, utxos))
        })
        .await?;
    let unspent: HashSet<_> = utxos
        .iter()
        .zip(outpoints.iter())
        .filter_map(|(u, o)| if u.is_some() { Some(o) } else { None })
        .collect();
    // Read after the db: an output spent by a transaction confirmed in between is missing from
    // the db UTXOs instead.
    let spent_in_mempool: HashSet<_> = {
        let mempool = state.mempool.lock().await;
        outpoints.iter().filter(|o| mempool.is_spent(o)).collect()
    };
    for e in result.iter_mut() {
        e.retain(|f| match f.outpoint() {
            Some(o) if spent_in_mempool.contains(&o) => false,
            Some(o) => {
                // For confirmed transactions, check if UTXO exists in DB
                if f.height > 0 {
                    unspent.contains(&o)
                } else {
                    // For mempool transactions (height == 0), keep outputs (positive v)
                    // as they represent unconfirmed UTXOs that should be included
                    f.v.vout().is_some()
                }
            }
            None => {
                // This handles mempool inputs (negative v) and transactions with v=0
                // For utxo_only mode, we don't want to include spending transactions
                false
            }
        });
    }
    Ok(())
}

async fn handle_subscribe_req(
    state: &Arc<State>,
    descriptor: be::Descriptor,
) -> Result<Resp, Error> {
    let (id, receiver) = subscribe_descriptor(state, descriptor).await?;
    sse_resp(state.clone(), id, receiver)
}

async fn subscribe_descriptor(
    state: &Arc<State>,
    descriptor: be::Descriptor,
) -> Result<(SubscriptionId, SubscriptionReceiver), Error> {
    let single_descriptors = descriptor.into_single_descriptors()?;
    let mut budget = DerivationBudget::new(state.max_derivations_per_request);

    // The script limit is checked before scanning and deriving, so that a refused request
    // doesn't cost that work. Scripts are counted before deduplication: an upper bound, which
    // also refuses a descriptor whose paths derive the same scripts once their total exceeds
    // the limit, even if the scripts left after deduplication would fit.
    let max_scripts = state.max_scripts_per_subscription().await;
    let too_many_scripts = || Error::Subscription(SubscriptionError::TooManyScripts);
    // Scripts watched by a path watching `watch_count` indexes: one without wildcard has a
    // single script, one with a wildcard watches at least `GAP_LIMIT`.
    let path_scripts = |desc: &be::Descriptor, watch_count: u32| {
        if desc.has_wildcard() {
            watch_count as usize
        } else {
            1
        }
    };
    // The paths not counted yet are bounded below by their minimum, known without scanning.
    let mut uncounted_min = single_descriptors
        .iter()
        .map(|desc| path_scripts(desc, GAP_LIMIT))
        .fold(0usize, usize::saturating_add);
    if uncounted_min > max_scripts {
        return Err(too_many_scripts());
    }
    let mut total_scripts = 0usize;
    let mut watch_counts = Vec::with_capacity(single_descriptors.len());
    for desc in single_descriptors.iter() {
        let single_descriptor_id = string_hash(&desc.normalized_id_string());
        let max_used_index = match state.descriptor_max_used_index(single_descriptor_id).await {
            Some(max_used_index) => max_used_index,
            None => {
                let max_used_index =
                    scan_descriptor_max_used_index(state, desc, &mut budget).await?;
                state
                    .record_descriptor_scan_max_used_index(single_descriptor_id, max_used_index)
                    .await;
                max_used_index
            }
        };
        let watch_count = subscription_watch_count(max_used_index)?;
        total_scripts = total_scripts.saturating_add(path_scripts(desc, watch_count));
        uncounted_min = uncounted_min.saturating_sub(path_scripts(desc, GAP_LIMIT));
        // Refuse before scanning the next paths.
        if total_scripts.saturating_add(uncounted_min) > max_scripts {
            return Err(too_many_scripts());
        }
        watch_counts.push((single_descriptor_id, watch_count));
    }

    let mut scripts = Vec::with_capacity(total_scripts);
    let mut descriptors = HashMap::new();
    for (desc, (single_descriptor_id, watch_count)) in single_descriptors.iter().zip(watch_counts) {
        scripts.extend(
            derive_script_hashes_batch(state, desc, 0, watch_count, &mut budget)
                .await?
                .0,
        );
        if desc.has_wildcard() {
            descriptors.insert(single_descriptor_id, watch_count);
        }
    }

    let subscription = state
        .subscribe_scripts(scripts, descriptors)
        .await
        .map_err(Error::Subscription)?;

    // A concurrent scan may have raised the highest used index after it was read above but before
    // the subscription was registered, in which case the scan's expansion missed this subscription.
    // Scans record the index before expanding, so re-checking after registering closes the gap.
    for desc in single_descriptors.iter().filter(|desc| desc.has_wildcard()) {
        let single_descriptor_id = string_hash(&desc.normalized_id_string());
        expand_subscriptions(state, desc, single_descriptor_id, &mut budget).await?;
    }

    Ok(subscription)
}

/// Expands active subscriptions on `desc` so that they keep watching `GAP_LIMIT` indexes past the
/// highest used index known for the descriptor, which scans may have increased since subscribing.
///
/// The expansion is a side effect of the request: when the derivations it needs exceed what is
/// left of the request `budget` it is skipped, a later request expands the subscriptions.
async fn expand_subscriptions(
    state: &Arc<State>,
    desc: &be::Descriptor,
    single_descriptor_id: u64,
    budget: &mut DerivationBudget,
) -> Result<(), Error> {
    let Some(max_used_index) = state.descriptor_max_used_index(single_descriptor_id).await else {
        return Ok(());
    };
    let Ok(watch_count) = subscription_watch_count(max_used_index) else {
        return Ok(());
    };
    let Some((start, end)) = state
        .subscription_expansion_range(single_descriptor_id, watch_count)
        .await
    else {
        return Ok(());
    };
    let scripts = match derive_script_hashes_batch(state, desc, start, end - start, budget).await {
        Ok((scripts, _)) => scripts,
        Err(Error::TooManyDerivations) => {
            log::debug!("subscription expansion skipped, derivation budget exhausted");
            return Ok(());
        }
        Err(e) => return Err(e),
    };
    state
        .expand_subscriptions(single_descriptor_id, start, &scripts)
        .await;
    Ok(())
}

async fn scan_descriptor_max_used_index(
    state: &Arc<State>,
    desc: &be::Descriptor,
    budget: &mut DerivationBudget,
) -> Result<Option<u32>, Error> {
    let mut max_used_index = None;

    for batch in 0..MAX_BATCH {
        let batch_start = batch * GAP_LIMIT;
        let (scripts, _) =
            derive_script_hashes_batch(state, desc, batch_start, GAP_LIMIT, budget).await?;

        let mut result = Vec::with_capacity(GAP_LIMIT as usize);
        let find_result = find_scripts(state, &mut result, scripts, 0).await?;
        if let Some(max_used_offset) = find_result.max_used_offset {
            max_used_index = Some(batch_start + max_used_offset);
        }

        if find_result.is_last {
            break;
        }
    }

    Ok(max_used_index)
}

fn sse_resp(
    state: Arc<State>,
    id: SubscriptionId,
    receiver: SubscriptionReceiver,
) -> Result<Resp, Error> {
    let cleanup = SubscriptionCleanup { state, id };
    let ready = stream::once(async {
        Ok::<Frame<Bytes>, Infallible>(Frame::data(Bytes::from_static(b": ready\n\n")))
    });
    let keepalive = keepalive_interval(SSE_KEEPALIVE_INTERVAL);
    let events = stream::unfold(
        (receiver, cleanup, keepalive),
        |(mut receiver, cleanup, mut keepalive)| async move {
            let bytes = match next_subscription_message(&mut receiver, &mut keepalive).await? {
                SubscriptionMessage::Event(event) => {
                    crate::inc_subscription_notification_counter(event.as_str(), "sent");
                    log::info!(
                        "subscription notification sent: id={}, event={event}",
                        cleanup.id
                    );
                    Bytes::from(sse_event(event, cleanup.state.tip().await))
                }
                SubscriptionMessage::Keepalive => Bytes::from_static(SSE_KEEPALIVE),
            };
            Some((
                Ok::<Frame<Bytes>, Infallible>(Frame::data(bytes)),
                (receiver, cleanup, keepalive),
            ))
        },
    );
    let body = BodyExt::boxed(StreamBody::new(ready.chain(events)));

    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "text/event-stream")
        .header(CACHE_CONTROL, "no-cache")
        .header("X-Accel-Buffering", "no")
        // the connection gave back its permit, see `SubscriptionStream`
        .header(header::CONNECTION, "close")
        .extension(SubscriptionStream)
        .body(body)
        .map_err(|_| Error::Other)
}

enum SubscriptionMessage {
    Event(SubscriptionEvent),
    Keepalive,
}

async fn next_subscription_message(
    receiver: &mut SubscriptionReceiver,
    keepalive: &mut Interval,
) -> Option<SubscriptionMessage> {
    tokio::select! {
        event = receiver.recv() => event.map(SubscriptionMessage::Event),
        _ = keepalive.tick() => Some(SubscriptionMessage::Keepalive),
    }
}

fn keepalive_interval(period: Duration) -> Interval {
    let mut interval = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    interval
}

struct SubscriptionCleanup {
    state: Arc<State>,
    id: SubscriptionId,
}

impl Drop for SubscriptionCleanup {
    fn drop(&mut self) {
        let state = self.state.clone();
        let id = self.id;
        tokio::spawn(async move {
            if !state.unsubscribe(id).await {
                log::info!("subscription close requested for unknown id={id}");
            }
        });
    }
}

fn sse_event(event: SubscriptionEvent, tip: Option<crate::BlockMeta>) -> String {
    let data = SseEvent {
        event_type: SseEventType::from(event),
        tip: tip.map(SseTip::from),
    };
    let data = serde_json::to_string(&data).expect("SSE event serialization cannot fail");
    format!("event: update\ndata: {data}\n\n")
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SseEvent {
    #[serde(rename = "type")]
    pub event_type: SseEventType,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tip: Option<SseTip>,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SseEventType {
    #[serde(rename = "tip")]
    Tip,
    #[serde(rename = "block")]
    Block,
    #[serde(rename = "mempool")]
    Mempool,
    #[serde(rename = "reorg")]
    Reorg,
}

impl From<SubscriptionEvent> for SseEventType {
    fn from(event: SubscriptionEvent) -> Self {
        match event {
            SubscriptionEvent::Tip => SseEventType::Tip,
            SubscriptionEvent::Block => SseEventType::Block,
            SubscriptionEvent::Mempool => SseEventType::Mempool,
            SubscriptionEvent::Reorg => SseEventType::Reorg,
        }
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SseTip {
    pub height: u32,
    pub block_hash: BlockHash,
    pub timestamp: u32,
}

impl From<crate::BlockMeta> for SseTip {
    fn from(tip: crate::BlockMeta) -> Self {
        Self {
            height: tip.h,
            block_hash: tip.b,
            timestamp: tip.t,
        }
    }
}

fn subscription_watch_count(max_used_index: Option<u32>) -> Result<u32, Error> {
    match max_used_index {
        Some(max_used_index) => max_used_index
            .checked_add(GAP_LIMIT)
            .and_then(|max_watch_index| max_watch_index.checked_add(1))
            .ok_or_else(|| Error::String("subscription derivation range overflow".to_string())),
        None => Ok(GAP_LIMIT),
    }
}

async fn find_scripts(
    state: &Arc<State>,
    result: &mut Vec<Vec<TxSeen>>,
    scripts: Vec<u64>,
    address_history_page: usize,
) -> Result<FindScriptsResult, Error> {
    // The mempool is read before the db: the blocks thread removes txs from the mempool after
    // indexing the block confirming them, so a tx missing from this mempool read because it was
    // just confirmed is found in the db read that follows.
    let mut seen_mempool = vec![Vec::new(); scripts.len()];
    state
        .mempool
        .lock()
        .await
        .append_seen(&scripts, &mut seen_mempool);
    let seen_blockchain = state
        .store_blocking(move |db| db.get_history(&scripts))
        .await?;
    let (seen, has_more) = history_page(
        seen_blockchain,
        seen_mempool,
        address_history_page,
        state.max_txs_seen,
    );
    let max_used_offset = seen
        .iter()
        .enumerate()
        .filter_map(|(index, txs_seen)| {
            if txs_seen.is_empty() {
                None
            } else {
                Some(index as u32)
            }
        })
        .max();
    let is_last = seen.iter().all(|e| e.is_empty());
    result.extend(seen);
    Ok(FindScriptsResult {
        is_last,
        has_more,
        max_used_offset,
    })
}

/// The page `page` of the history of each script, and whether the script has entries after it.
///
/// The history of a script is its confirmed entries followed by its mempool entries, so that a
/// page has at most `max_txs_seen` entries, mempool included, and the mempool entries come on
/// the page where the confirmed history ends.
///
/// Since the mempool is read before the db, a tx confirmed in between is in both: it is removed
/// from the mempool entries of the script.
fn history_page(
    seen_blockchain: Vec<Vec<TxSeen>>,
    seen_mempool: Vec<Vec<TxSeen>>,
    page: usize,
    max_txs_seen: usize,
) -> (Vec<Vec<TxSeen>>, Vec<bool>) {
    let start = page.saturating_mul(max_txs_seen);
    let end = start.saturating_add(max_txs_seen);
    let mut has_more = Vec::with_capacity(seen_blockchain.len());
    let mut result = Vec::with_capacity(seen_blockchain.len());

    for (confirmed, mut mempool) in seen_blockchain.into_iter().zip(seen_mempool) {
        if !mempool.is_empty() && !confirmed.is_empty() {
            let mempool_txids: HashSet<_> = mempool.iter().map(|tx_seen| tx_seen.txid).collect();
            let confirmed_txids: HashSet<_> = confirmed
                .iter()
                .map(|tx_seen| tx_seen.txid)
                .filter(|txid| mempool_txids.contains(txid))
                .collect();
            mempool.retain(|tx_seen| !confirmed_txids.contains(&tx_seen.txid));
        }
        has_more.push(confirmed.len().saturating_add(mempool.len()) > end);
        result.push(
            confirmed
                .into_iter()
                .chain(mempool)
                .skip(start)
                .take(max_txs_seen)
                .collect(),
        );
    }

    (result, has_more)
}

/// Everything a waterfalls response needs, read from the same indexed blocks
struct WaterfallsScan {
    map: BTreeMap<String, Vec<Vec<TxSeen>>>,
    has_more: Vec<String>,
    tip_hash: Option<BlockHash>,
    tip_meta: Option<crate::BlockMeta>,
    derivations_duration: Duration,
}

struct FindScriptsResult {
    is_last: bool,
    has_more: Vec<bool>,
    max_used_offset: Option<u32>,
}

/// Derive script hashes for a batch of indices from a descriptor.
///
/// Returns a tuple of (script_hashes, derivation_duration).
/// The derivation_duration is the time spent deriving the indexes missing from the cache.
///
/// Derivation is CPU bound and costs one key derivation per key of the descriptor and index:
/// it runs on tokio's blocking thread pool, so that heavy requests don't stall the other
/// tasks scheduled on the async workers. [`State::derivation_permits`] bounds the derivations
/// running at once to the number of cores, so they don't compete for the CPU with the async
/// workers either. The derived scripts are cached by the blocking task itself, so they are kept
/// even if the request is cancelled while waiting for it.
///
/// The indexes missing from the cache are taken from `budget`, failing with
/// [`Error::TooManyDerivations`] before deriving anything if it is not enough. Their cost in
/// key derivations is bounded by `--max-descriptor-keys`.
async fn derive_script_hashes_batch(
    state: &Arc<State>,
    desc: &be::Descriptor,
    start_index: u32,
    count: u32,
    budget: &mut DerivationBudget,
) -> Result<(Vec<u64>, Duration), Error> {
    let desc_str = desc.to_string();
    // a descriptor without wildcard has a single script
    let count = if desc.has_wildcard() {
        count
    } else {
        count.min(1)
    };
    let keys: Vec<_> = (start_index..start_index + count)
        .map(|index| (index, DerivationCache::hash(&desc_str, index)))
        .collect();

    let cached: Vec<_> = {
        let mut cache = state.derivation_cache.lock().await;
        keys.iter().map(|(_, key)| cache.get(*key)).collect()
    };
    let missing: Vec<_> = keys
        .iter()
        .zip(cached.iter())
        .filter(|(_, cached)| cached.is_none())
        .map(|(index_key, _)| *index_key)
        .collect();
    if missing.is_empty() {
        return Ok((cached.into_iter().flatten().collect(), Duration::ZERO));
    }
    budget.spend(missing.len())?;

    // The semaphore is never closed, so acquiring doesn't fail.
    let permit = Arc::clone(&state.derivation_permits)
        .acquire_owned()
        .await
        .map_err(|e| Error::String(format!("derivation permits closed: {e}")))?;
    // The cache lock is released while deriving, so one large request does not block the others.
    let (derived, derivations_duration) = {
        let state = Arc::clone(state);
        let desc = desc.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let start = Instant::now();
            let derived = missing
                .iter()
                .map(|(index, _)| {
                    desc.script_pubkey_at_derivation_index(*index)
                        .map(|script_pubkey| state.store.hash(&script_pubkey))
                        .inspect_err(|e| log::error!("script derivation failed: {e}"))
                })
                .collect::<Result<Vec<_>, _>>()?;
            let mut cache = state.derivation_cache.blocking_lock();
            for ((_, key), script_hash) in missing.iter().zip(derived.iter()) {
                cache.add(*key, *script_hash);
            }
            Ok::<_, Error>((derived, start.elapsed()))
        })
        .await
        .map_err(|e| {
            log::error!("derivation task failed: {e}");
            Error::String(format!("derivation task failed: {e}"))
        })??
    };

    let mut derived = derived.into_iter();
    let scripts = cached
        .into_iter()
        .map(|cached| cached.or_else(|| derived.next()))
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| Error::String("missing derived script".to_string()))?;

    Ok((scripts, derivations_duration))
}

/// This function is used to wrap the route function so that it never returns an error but always a response
/// However, the signature must return Result anyway to be used in the service_fn
pub async fn infallible_route(
    state: &Arc<State>,
    client: &Arc<NodeClient>,
    req: Request<Incoming>,
    network: Network,
    add_cors: bool,
    expose_metrics: bool,
) -> Result<Resp, hyper::Error> {
    let is_head = req.method() == Method::HEAD;
    let mut response = match route(state, client, req, network, expose_metrics).await {
        Ok(r) => r,
        Err(e) => error_resp(error_status(&e), &e),
    };

    if add_cors {
        add_cors_headers(&mut response);
    }

    if is_head {
        response = strip_head_body(response);
    }

    Ok(response)
}

/// The response to the requests of a connection over `--max-connections`, it closes the
/// connection.
pub fn too_many_connections_resp(add_cors: bool) -> Resp {
    let error = Error::TooManyConnections;
    let mut response = error_resp(error_status(&error), &error);
    response.headers_mut().insert(
        header::CONNECTION,
        header::HeaderValue::from_static("close"),
    );
    if add_cors {
        add_cors_headers(&mut response);
    }
    response
}

fn add_cors_headers(response: &mut Resp) {
    let headers = response.headers_mut();
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        header::HeaderValue::from_static("*"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        header::HeaderValue::from_static("GET, HEAD, POST, OPTIONS"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        header::HeaderValue::from_static("Content-Type"),
    );
    // Let browser clients read when to retry a 503, and the block of a raw transaction
    headers.insert(
        header::ACCESS_CONTROL_EXPOSE_HEADERS,
        header::HeaderValue::from_static(EXPOSED_HEADERS),
    );
}

/// Encode all registered prometheus metrics in the text exposition format.
///
/// No cache header is set: every scrape must see fresh values.
pub(crate) async fn metrics_resp(state: &State) -> Result<Resp, Error> {
    let encoder = prometheus::TextEncoder::new();

    state.update_descriptor_max_used_index_metrics().await;
    let metric_families = prometheus::gather();
    let mut buffer = vec![];
    encoder
        .encode(&metric_families, &mut buffer)
        .map_err(|e| Error::String(format!("{e:?}")))?;
    any_resp(buffer, StatusCode::OK, Some("text/plain"), None, None)
}

/// Route of the dedicated metrics listener: it serves only `/metrics`
pub async fn infallible_metrics_route(
    state: &State,
    req: Request<Incoming>,
) -> Result<Resp, hyper::Error> {
    let is_head = req.method() == Method::HEAD;
    let result = match (req.method(), req.uri().path()) {
        (&Method::GET | &Method::HEAD, "/metrics") => metrics_resp(state).await,
        _ => str_resp("endpoint not found".to_string(), StatusCode::NOT_FOUND),
    };
    let mut response = result.unwrap_or_else(|e| error_resp(error_status(&e), &e));
    if is_head {
        response = strip_head_body(response);
    }
    Ok(response)
}

fn string_hash(s: &str) -> u64 {
    let mut hasher = DefaultHasher::default();
    s.hash(&mut hasher);
    hasher.finish()
}

#[derive(Serialize)]
struct BuildInfo {
    version: &'static str,
    git_commit: &'static str,
}

fn get_build_info() -> BuildInfo {
    BuildInfo {
        version: env!("CARGO_PKG_VERSION"),
        git_commit: env!("GIT_COMMIT_HASH"),
    }
}

/// Derivation indexes a request can still derive, see `--max-derivations-per-request`.
pub(crate) struct DerivationBudget {
    remaining: usize,
}

impl DerivationBudget {
    pub(crate) fn new(max: usize) -> Self {
        Self { remaining: max }
    }

    /// Takes `indexes` from the budget, or fails leaving it untouched.
    fn spend(&mut self, indexes: usize) -> Result<(), Error> {
        match self.remaining.checked_sub(indexes) {
            Some(remaining) => {
                self.remaining = remaining;
                Ok(())
            }
            None => Err(Error::TooManyDerivations),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::server::subscription::Subscriptions;

    /// [`super::parse_query`] with the default descriptor limits
    fn parse_query(
        query: &str,
        key: &Identity,
        is_testnet_or_regtest: bool,
        max_addresses: usize,
        network: Network,
    ) -> Result<WaterfallRequest, Error> {
        super::parse_query(
            query,
            key,
            is_testnet_or_regtest,
            max_addresses,
            network,
            &Default::default(),
        )
    }

    const MAINNET_DESC: &str = "elwpkh([a12b02f4/44'/0'/0']xpub6BzhLAQUDcBUfHRQHZxDF2AbcJqp4Kaeq6bzJpXrjrWuK26ymTFwkEFbxPra2bJ7yeZKbDjfDeFwxe93JMqpo5SsPJH6dZdvV9kMzJkAZ69/0/*)#20ufqv7z";
    const TESTNET_DESC: &str = "elwpkh(tpubDC8msFGeGuwnKG9Upg7DM2b4DaRqg3CUZa5g8v2SRQ6K4NSkxUgd7HsL2XVWbVm39yBA4LAxysQAm397zwQSQoQgewGiYZqrA9DsP4zbQ1M/<0;1>/*)#v7pu3vak";
    const BITCOIN_MAINNET_DESC: &str = "wpkh([a12b02f4/44'/0'/0']xpub6BzhLAQUDcBUfHRQHZxDF2AbcJqp4Kaeq6bzJpXrjrWuK26ymTFwkEFbxPra2bJ7yeZKbDjfDeFwxe93JMqpo5SsPJH6dZdvV9kMzJkAZ69/0/*)#20ufqv7z";
    const BITCOIN_TESTNET_DESC: &str = "wpkh(tpubDC8msFGeGuwnKG9Upg7DM2b4DaRqg3CUZa5g8v2SRQ6K4NSkxUgd7HsL2XVWbVm39yBA4LAxysQAm397zwQSQoQgewGiYZqrA9DsP4zbQ1M/<0;1>/*)#v7pu3vak";
    const CONFIDENTIAL_TESTNET_DESC: &str = "ct(slip77(1bda6cd71a1e206e3eb793e5a4d98a46c3fa473c9ab7bdef9bb9c814764d6614),elwpkh([cb4ba44a/84'/1'/0']tpubDDrybtUajFcgXC85rvwPsh1oU7Azx4kJ9BAiRzMbByqK7UnVXY3gDRJPwEDfaQwguNUZFzrhavJGgEhbsfuebyxUSZQnjLezWVm2Vdqb7UM/<0;1>/*))#za9ktavp";

    #[test]
    fn query_parsing_applies_configured_descriptor_limits() {
        let key = age::x25519::Identity::generate();
        let three_paths = TESTNET_DESC
            .split('#')
            .next()
            .unwrap()
            .replace("<0;1>", "<0;1;2>");
        let query = encode_query(&three_paths, None);
        let network = Network::LiquidTestnet;

        let default = be::DescriptorLimits::default();
        let three = be::DescriptorLimits {
            max_paths: 3,
            ..default
        };
        let one_key = be::DescriptorLimits {
            max_keys: 1,
            ..three
        };

        let parse = |limits| super::parse_query(&query, &key, true, 100, network, limits);
        assert!(matches!(parse(&default), Err(Error::InvalidDescriptor(_))));
        assert!(parse(&three).is_ok());
        assert!(parse(&one_key).is_ok());
        let zero_keys = be::DescriptorLimits {
            max_keys: 0,
            ..three
        };
        assert!(matches!(
            parse(&zero_keys),
            Err(Error::InvalidDescriptor(_))
        ));

        let parse = |limits| super::parse_descriptor_query(&query, &key, true, network, limits);
        assert!(matches!(parse(&default), Err(Error::InvalidDescriptor(_))));
        assert!(parse(&three).is_ok());
    }

    #[test]
    fn test_parse_query() {
        // Test missing descriptor field
        let key = age::x25519::Identity::generate();
        let result = parse_query("", &key, false, 100, Network::Liquid);
        assert!(matches!(result, Err(Error::AtLeastOneFieldMandatory)));

        // Test invalid descriptor
        let result =
            parse_query("descriptor=invalid", &key, false, 100, Network::Liquid).unwrap_err();
        let bad_descriptor = "BadDescriptor(\"Not an Elements Descriptor\")".to_string();
        assert_eq!(result, Error::InvalidDescriptor(bad_descriptor.clone()));

        // Test empty descriptor
        let result = parse_query("descriptor=", &key, false, 100, Network::Liquid).unwrap_err();
        assert_eq!(result, Error::InvalidDescriptor(bad_descriptor));

        // Test valid clear descriptor
        let query = encode_query(MAINNET_DESC, None);
        let result = parse_query(&query, &key, false, 100, Network::Liquid).unwrap();
        assert_eq!(
            result.descriptor().unwrap().descriptor.to_string(),
            MAINNET_DESC
        );
        assert_eq!(result.page(), 0);
        assert!(!result.sign());

        // Signing is asked with `sign=true`
        let result = parse_query(
            &format!("{query}&sign=true"),
            &key,
            false,
            100,
            Network::Liquid,
        )
        .unwrap();
        assert!(result.sign());
        let query_addresses = "addresses=ex1qq6krj23yx9s4xjeas453huxx8azrk942qrxsvh&sign=true";
        let result = parse_query(query_addresses, &key, false, 100, Network::Liquid).unwrap();
        assert!(result.sign());

        // Test valid encrypted descriptor
        let encrypted = encryption::encrypt(MAINNET_DESC, key.to_public()).unwrap();
        let query = encode_query(&encrypted, None);
        let result = parse_query(&query, &key, false, 100, Network::Liquid).unwrap();
        assert_eq!(
            result.descriptor().unwrap().descriptor.to_string(),
            MAINNET_DESC
        );

        // Test with page parameter
        let query = encode_query(MAINNET_DESC, Some(5));
        let result = parse_query(&query, &key, false, 100, Network::Liquid).unwrap();
        assert_eq!(result.page(), 5);

        // Test wrong network (mainnet xpub on testnet) and then right network
        let query = encode_query(MAINNET_DESC, None);
        let result = parse_query(&query, &key, true, 100, Network::LiquidTestnet).unwrap_err();
        assert_eq!(result, Error::WrongNetwork);
        let result = parse_query(&query, &key, false, 100, Network::Liquid).unwrap();
        assert_eq!(
            result.descriptor().unwrap().descriptor.to_string(),
            MAINNET_DESC
        );

        // Test wrong network (testnet xpub on mainnet) and then right network
        let query = encode_query(TESTNET_DESC, None);
        let result = parse_query(&query, &key, false, 100, Network::Liquid).unwrap_err();
        assert_eq!(result, Error::WrongNetwork);
        let result = parse_query(&query, &key, true, 100, Network::LiquidTestnet).unwrap();
        assert_eq!(
            result.descriptor().unwrap().descriptor.to_string(),
            TESTNET_DESC
        );

        // Test Invalid Address
        let result = parse_query("addresses=ciao", &key, false, 100, Network::Liquid).unwrap_err();
        assert!(matches!(result, Error::InvalidAddress(_)));

        // Test Valid mainnet Address
        let mainnet_address = "ex1qq6krj23yx9s4xjeas453huxx8azrk942qrxsvh";
        let result = parse_query(
            &format!("addresses={mainnet_address}"),
            &key,
            false,
            100,
            Network::Liquid,
        )
        .unwrap();
        assert_eq!(result.addresses().unwrap().addresses.len(), 1);
        assert_eq!(
            result.addresses().unwrap().addresses[0].to_string(),
            mainnet_address
        );

        // Test Valid testnet Address
        let testnet_address = "tex1qv0s62sz6xnxf9d4qkvsnwqs5pz9k9q8dpp0q2h";
        let result = parse_query(
            &format!("addresses={testnet_address}"),
            &key,
            true,
            100,
            Network::LiquidTestnet,
        )
        .unwrap();
        assert_eq!(result.addresses().unwrap().addresses.len(), 1);
        assert_eq!(
            result.addresses().unwrap().addresses[0].to_string(),
            testnet_address
        );

        let result = parse_query(
            &format!("addresses={mainnet_address},{mainnet_address}&page=1"),
            &key,
            false,
            100,
            Network::Liquid,
        )
        .unwrap_err();
        assert_eq!(result, Error::AddressPageRequiresSingleAddress);

        // Test Invalid Address (blinding key)
        let result = parse_query("addresses=lq1qqgyxa469eaugae2sz3q8qzaqy0v57ecuekzyngfac5nw4z87yqskc5tp2wtueqq6am0x062zewkrl9lr0cqwvw0j9633xqe2e", &key, false, 100, Network::Liquid).unwrap_err();
        assert_eq!(result, Error::AddressCannotBeBlinded);

        // Test too many addresses
        let result = parse_query("addresses=ex1qq6krj23yx9s4xjeas453huxx8azrk942qrxsvh,ex1qq6krj23yx9s4xjeas453huxx8azrk942qrxsvh,ex1qq6krj23yx9s4xjeas453huxx8azrk942qrxsvh", &key, false, 2, Network::Liquid).unwrap_err();
        assert_eq!(result, Error::TooManyAddresses);

        // Test too many addresses, fast checks
        let result = parse_query("addresses=,,,", &key, false, 2, Network::Liquid).unwrap_err();
        assert_eq!(result, Error::TooManyAddresses);
        let long_str: String = "a".repeat(400);
        let query = format!("addresses={long_str}");
        let result = parse_query(&query, &key, false, 2, Network::Liquid).unwrap_err();
        assert_eq!(result, Error::TooManyAddresses);

        // Test Bitcoin mainnet descriptor (should fail as it's not an Elements descriptor)
        let query = encode_query(BITCOIN_MAINNET_DESC, None);
        let result = parse_query(&query, &key, false, 100, Network::Liquid).unwrap_err();
        let bad_descriptor = "BadDescriptor(\"Not an Elements Descriptor\")".to_string();
        assert_eq!(result, Error::InvalidDescriptor(bad_descriptor.clone()));

        // Test Bitcoin testnet descriptor (should fail as it's not an Elements descriptor)
        let query = encode_query(BITCOIN_TESTNET_DESC, None);
        let result = parse_query(&query, &key, true, 100, Network::LiquidTestnet).unwrap_err();
        assert_eq!(result, Error::InvalidDescriptor(bad_descriptor.clone()));

        // Test Bitcoin mainnet descriptor on testnet network (should fail as it's not an Elements descriptor)
        let query = encode_query(BITCOIN_MAINNET_DESC, None);
        let result = parse_query(&query, &key, true, 100, Network::LiquidTestnet).unwrap_err();
        assert_eq!(result, Error::InvalidDescriptor(bad_descriptor.clone()));

        // Test Bitcoin testnet descriptor on mainnet network (should fail as it's not an Elements descriptor)
        let query = encode_query(BITCOIN_TESTNET_DESC, None);
        let result = parse_query(&query, &key, false, 100, Network::Liquid).unwrap_err();
        assert_eq!(result, Error::InvalidDescriptor(bad_descriptor.clone()));

        // Test encrypted Bitcoin mainnet descriptor (should fail as it's not an Elements descriptor)
        let encrypted = encryption::encrypt(BITCOIN_MAINNET_DESC, key.to_public()).unwrap();
        let query = encode_query(&encrypted, None);
        let result = parse_query(&query, &key, false, 100, Network::Liquid).unwrap_err();
        assert_eq!(result, Error::InvalidDescriptor(bad_descriptor.clone()));

        // Test encrypted Bitcoin testnet descriptor (should fail as it's not an Elements descriptor)
        let encrypted = encryption::encrypt(BITCOIN_TESTNET_DESC, key.to_public()).unwrap();
        let query = encode_query(&encrypted, None);
        let result = parse_query(&query, &key, true, 100, Network::LiquidTestnet).unwrap_err();
        assert_eq!(result, Error::InvalidDescriptor(bad_descriptor));
    }

    #[test]
    fn test_invalid_descriptor_is_bad_request() {
        let error = Error::InvalidDescriptor("BadDescriptor".to_string());
        assert_eq!(error_status(&error), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn server_timing_header_uses_milliseconds() {
        let mut response = str_resp(String::new(), StatusCode::OK).unwrap();

        add_server_timing_header(&mut response, Duration::from_micros(1_234)).unwrap();

        assert_eq!(
            response.headers().get("server-timing").unwrap(),
            "total;dur=1.234"
        );
    }

    #[test]
    fn test_confidential_descriptor_is_bad_request() {
        let key = age::x25519::Identity::generate();
        let query = encode_query(CONFIDENTIAL_TESTNET_DESC, None);
        let result = parse_query(&query, &key, true, 100, Network::LiquidTestnet).unwrap_err();

        assert!(matches!(
            result,
            Error::InvalidDescriptor(ref message)
                if message.contains("without ct(...)")
        ));
        assert_eq!(error_status(&result), StatusCode::BAD_REQUEST);
    }

    fn encode_query(descriptor: &str, page: Option<u16>) -> String {
        let mut serializer = form_urlencoded::Serializer::new(String::new());
        serializer.append_pair("descriptor", descriptor);
        if let Some(page) = page {
            serializer.append_pair("page", &page.to_string());
        }
        serializer.finish()
    }

    #[test]
    fn test_subscription_watch_count() {
        assert_eq!(subscription_watch_count(None).unwrap(), GAP_LIMIT);
        assert_eq!(subscription_watch_count(Some(0)).unwrap(), GAP_LIMIT + 1);
        assert_eq!(
            subscription_watch_count(Some(GAP_LIMIT)).unwrap(),
            GAP_LIMIT * 2 + 1
        );
        assert!(subscription_watch_count(Some(u32::MAX)).is_err());
        assert!(subscription_watch_count(Some(u32::MAX - GAP_LIMIT)).is_err());
    }

    #[test]
    fn test_sse_event() {
        assert_eq!(
            sse_event(SubscriptionEvent::Tip, Some(test_tip())),
            format!(
                "event: update\ndata: {{\"type\":\"tip\",\"tip\":{{\"height\":42,\"block_hash\":\"{}\",\"timestamp\":123}}}}\n\n",
                test_tip().b
            )
        );
        assert_eq!(
            sse_event(SubscriptionEvent::Block, Some(test_tip())),
            format!(
                "event: update\ndata: {{\"type\":\"block\",\"tip\":{{\"height\":42,\"block_hash\":\"{}\",\"timestamp\":123}}}}\n\n",
                test_tip().b
            )
        );
        assert_eq!(
            sse_event(SubscriptionEvent::Mempool, None),
            "event: update\ndata: {\"type\":\"mempool\"}\n\n"
        );
        assert_eq!(
            sse_event(SubscriptionEvent::Reorg, Some(test_tip())),
            format!(
                "event: update\ndata: {{\"type\":\"reorg\",\"tip\":{{\"height\":42,\"block_hash\":\"{}\",\"timestamp\":123}}}}\n\n",
                test_tip().b
            )
        );
    }

    #[tokio::test]
    async fn sse_keepalive_waits_for_interval() {
        let mut subscriptions = Subscriptions::new(1, 1);
        let (_id, mut receiver) = subscriptions.subscribe(vec![1], HashMap::new()).unwrap();
        let mut keepalive = keepalive_interval(Duration::from_millis(20));

        assert!(tokio::time::timeout(
            Duration::from_millis(1),
            next_subscription_message(&mut receiver, &mut keepalive)
        )
        .await
        .is_err());

        let message = tokio::time::timeout(
            Duration::from_secs(1),
            next_subscription_message(&mut receiver, &mut keepalive),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(matches!(message, SubscriptionMessage::Keepalive));
        assert_eq!(SSE_KEEPALIVE, b": keepalive\n\n");
    }

    fn test_tip() -> crate::BlockMeta {
        crate::BlockMeta {
            h: 42,
            b: BlockHash::from_str(
                "0000000000000000000000000000000000000000000000000000000000000042",
            )
            .unwrap(),
            t: 123,
        }
    }

    #[test]
    fn test_get_build_info() {
        let build_info = get_build_info();

        // Test that the build info contains expected fields
        assert!(!build_info.version.is_empty());
        assert!(!build_info.git_commit.is_empty());

        // Test that git_commit looks like a hash (40 hex characters, known values, or hash with -dirty suffix)
        assert!(
            build_info.git_commit == "unknown"
                || build_info.git_commit == "nix-build"
                || (build_info.git_commit.len() == 40
                    && build_info.git_commit.chars().all(|c| c.is_ascii_hexdigit()))
                || (build_info.git_commit.ends_with("-dirty")
                    && build_info.git_commit.len() == 46  // 40 + "-dirty"
                    && build_info.git_commit[..40].chars().all(|c| c.is_ascii_hexdigit()))
        );

        // Test JSON serialization
        let json = serde_json::to_string(&build_info).unwrap();
        assert!(json.contains("version"));
        assert!(json.contains("git_commit"));
    }

    #[test]
    fn immutable_response_has_cache_policy() {
        let response = immutable_resp(Vec::new(), "application/octet-stream").unwrap();

        assert_eq!(
            response.headers().get(CACHE_CONTROL).unwrap(),
            IMMUTABLE_CACHE_CONTROL
        );
    }

    #[test]
    fn test_history_page() {
        let txid = |n: u8| crate::be::Txid::from_str(&format!("{n:064x}")).unwrap();
        let heights = |page: &[TxSeen]| page.iter().map(|tx| tx.height).collect::<Vec<_>>();
        let confirmed = vec![
            vec![
                TxSeen::new(txid(1), 1, V::Undefined),
                TxSeen::new(txid(2), 2, V::Undefined),
                TxSeen::new(txid(3), 3, V::Undefined),
            ],
            vec![TxSeen::new(txid(10), 10, V::Undefined)],
        ];

        let (page, has_more) = history_page(confirmed.clone(), vec![vec![], vec![]], 0, 2);
        assert_eq!(heights(&page[0]), vec![1, 2]);
        assert_eq!(heights(&page[1]), vec![10]);
        assert_eq!(has_more, vec![true, false]);

        let (page, has_more) = history_page(confirmed.clone(), vec![vec![], vec![]], 1, 2);
        assert_eq!(heights(&page[0]), vec![3]);
        assert!(page[1].is_empty());
        assert_eq!(has_more, vec![false, false]);

        // The mempool entries follow the confirmed ones and count toward the page size; the
        // mempool entry of a tx confirmed in between the two reads is dropped
        let mempool = vec![
            vec![
                TxSeen::mempool(txid(4), V::Undefined),
                TxSeen::mempool(txid(5), V::Undefined),
            ],
            vec![
                TxSeen::mempool(txid(10), V::Undefined),
                TxSeen::mempool(txid(11), V::Undefined),
            ],
        ];
        let (page, has_more) = history_page(confirmed.clone(), mempool.clone(), 0, 2);
        assert_eq!(heights(&page[0]), vec![1, 2]);
        assert_eq!(heights(&page[1]), vec![10, 0]);
        assert_eq!(page[1][1].txid, txid(11));
        assert_eq!(has_more, vec![true, false]);

        let (page, has_more) = history_page(confirmed.clone(), mempool.clone(), 1, 2);
        assert_eq!(heights(&page[0]), vec![3, 0]);
        assert_eq!(page[0][1].txid, txid(4));
        assert_eq!(has_more, vec![true, false]);

        let (page, has_more) = history_page(confirmed, mempool, 2, 2);
        assert_eq!(page[0].len(), 1);
        assert_eq!(page[0][0].txid, txid(5));
        assert_eq!(has_more, vec![false, false]);
    }

    /// Store access must not run on the async runtime (#53): while a store read is stuck, other
    /// tasks of a `current_thread` runtime must keep making progress.
    #[test]
    fn slow_store_does_not_block_current_thread_runtime() {
        const STORE_DELAY: Duration = Duration::from_millis(300);

        let state = Arc::new(route_test_state());
        let address = "ex1qq6krj23yx9s4xjeas453huxx8azrk942qrxsvh";
        let address = be::Address::from_str(address, Network::Liquid).unwrap();
        let script_hash = state.store.hash(address.script_pubkey().as_bytes());
        let txid = "1111111111111111111111111111111111111111111111111111111111111111";
        let txid = crate::be::Txid::from_str(txid).unwrap();

        // Hold the store lock from another thread, so that store reads block for STORE_DELAY.
        // The thread reports when it took the lock and returns when it is about to release it.
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let holder_state = Arc::clone(&state);
        let holder = std::thread::spawn(move || {
            #[allow(irrefutable_let_patterns)]
            let crate::store::AnyStore::Mem(store) = &holder_state.store
            else {
                unreachable!("test state uses the memory store")
            };
            let mut history = store.lock_history();
            history.insert(script_hash, vec![TxSeen::new(txid, 1, V::Vout(0))]);
            locked_tx.send(Instant::now()).unwrap();
            std::thread::sleep(STORE_DELAY);
            Instant::now()
        });
        let locked_at = locked_rx.recv().unwrap();

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let (ticker_done, response_done) = rt.block_on(async {
            let ticker = tokio::spawn(async {
                tokio::time::sleep(Duration::from_millis(10)).await;
                Instant::now()
            });
            let request = WaterfallRequest::Addresses(AddressesRequest {
                addresses: vec![address],
                page: 0,
                utxo_only: false,
                sign: false,
            });
            let response = async {
                let response =
                    handle_waterfalls_req(&state, request, WithTip::No, false, Network::Liquid)
                        .await;
                (response, Instant::now())
            };
            let ((response, response_done), ticker_done) = tokio::join!(response, ticker);

            let response = response.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let body = response.into_body().collect().await.unwrap().to_bytes();
            let body = std::str::from_utf8(&body).unwrap();
            assert!(body.contains(&txid.to_string()), "{body}");

            (ticker_done.unwrap(), response_done)
        });
        let released_at = holder.join().unwrap();

        // The response needs the store, so it can't complete while the lock is held.
        assert!(response_done.duration_since(locked_at) >= STORE_DELAY);
        // The timer must fire while the store is still locked. A blocked runtime can only run it
        // after the blocking read returns, so after the lock is released.
        assert!(
            ticker_done < released_at,
            "runtime blocked by the store: timer fired {:?} after the store was locked",
            ticker_done.duration_since(locked_at)
        );
    }

    #[tokio::test]
    async fn block_snapshot_retries_read_overlapping_block_update() {
        let state = route_test_state();
        let mut attempts = 0;
        let result = with_block_snapshot(&state, || {
            attempts += 1;
            if attempts == 1 {
                // A block is indexed while the first read runs
                drop(state.begin_block_update());
            }
            let attempt = attempts;
            async move { Ok(attempt) }
        })
        .await;
        assert_eq!(result.unwrap(), 2);
    }

    #[tokio::test]
    async fn block_snapshot_discards_error_of_overlapping_read() {
        let state = route_test_state();
        let mut attempts = 0;
        let result = with_block_snapshot(&state, || {
            attempts += 1;
            let first = attempts == 1;
            if first {
                drop(state.begin_block_update());
            }
            async move {
                if first {
                    Err(Error::UtxoOnlyHistoryTooLarge)
                } else {
                    Ok(())
                }
            }
        })
        .await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn block_snapshot_gives_up_when_blocks_keep_changing() {
        let state = route_test_state();
        let mut attempts = 0;
        let result = with_block_snapshot(&state, || {
            attempts += 1;
            drop(state.begin_block_update());
            async { Ok(()) }
        })
        .await;
        assert!(matches!(result, Err(Error::BlockchainChanged)));
        assert_eq!(attempts, SNAPSHOT_ATTEMPTS);

        let response = error_resp(
            error_status(&Error::BlockchainChanged),
            &Error::BlockchainChanged,
        );
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.headers()[header::RETRY_AFTER], "1");
    }

    #[tokio::test]
    async fn block_snapshot_waits_for_update_in_progress() {
        let state = Arc::new(route_test_state());
        let guard_state = Arc::clone(&state);
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let updater = std::thread::spawn(move || {
            let guard = guard_state.begin_block_update();
            started_tx.send(()).unwrap();
            std::thread::sleep(Duration::from_millis(50));
            drop(guard);
        });
        started_rx.await.unwrap();

        let result = with_block_snapshot(&state, || {
            // The read starts only once the update is over
            let seq = state.block_update_seq();
            async move { Ok(seq) }
        })
        .await;
        assert_eq!(result.unwrap(), 2);
        updater.join().unwrap();
    }

    /// A block indexed while a waterfalls request reads the store must not produce a response
    /// mixing the tip from before the block with the history from after it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn waterfalls_response_not_mixed_with_block_indexed_meanwhile() {
        let state = Arc::new(route_test_state());
        let address = "ex1qq6krj23yx9s4xjeas453huxx8azrk942qrxsvh";
        let address = be::Address::from_str(address, Network::Liquid).unwrap();
        let script_hash = state.store.hash(address.script_pubkey().as_bytes());
        let block_hash = |n: u8| BlockHash::from_str(&format!("{n:064x}")).unwrap();
        let txid = |n: u8| crate::be::Txid::from_str(&format!("{n:064x}")).unwrap();
        for height in 0..2u8 {
            state
                .set_hash_ts(&crate::store::BlockMeta::new(
                    height.into(),
                    block_hash(height + 1),
                    0,
                ))
                .await;
        }
        #[allow(irrefutable_let_patterns)]
        let crate::store::AnyStore::Mem(store) = &state.store
        else {
            unreachable!("test state uses the memory store")
        };
        store
            .lock_history()
            .insert(script_hash, vec![TxSeen::new(txid(1), 1, V::Vout(0))]);

        // Index block 2 while the request is blocked on the store. As the real indexer does, the
        // store write ends before the block hash is added, leaving the request a window where
        // it sees the new history but not the new block hash and tip.
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let indexer_state = Arc::clone(&state);
        let indexer = std::thread::spawn(move || {
            #[allow(irrefutable_let_patterns)]
            let crate::store::AnyStore::Mem(store) = &indexer_state.store
            else {
                unreachable!("test state uses the memory store")
            };
            let mut history = store.lock_history();
            locked_tx.send(()).unwrap();
            std::thread::sleep(Duration::from_millis(100));
            let block_update = indexer_state.begin_block_update();
            history
                .get_mut(&script_hash)
                .unwrap()
                .push(TxSeen::new(txid(2), 2, V::Vout(0)));
            drop(history);
            std::thread::sleep(Duration::from_millis(200));
            indexer_state
                .blocks_hash_ts
                .blocking_lock()
                .push((block_hash(3), 0));
            drop(block_update);
        });
        locked_rx.recv().unwrap();

        let request = WaterfallRequest::Addresses(AddressesRequest {
            addresses: vec![address],
            page: 0,
            utxo_only: false,
            sign: false,
        });
        let response = handle_waterfalls_req(&state, request, WithTip::All, false, Network::Liquid)
            .await
            .unwrap();
        indexer.join().unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let response: WaterfallResponse = serde_json::from_slice(&body).unwrap();

        let tip = response.tip_meta.unwrap();
        assert_eq!((tip.h, tip.b), (2, block_hash(3)));
        let history = &response.txs_seen["addresses"][0];
        assert_eq!(
            history.iter().map(|tx| tx.height).collect::<Vec<_>>(),
            vec![1, 2]
        );
        assert!(history.iter().all(|tx| tx.block_hash.is_some()));
    }

    #[tokio::test]
    async fn derivation_batch_mixes_cached_and_derived_indexes() {
        let state = Arc::new(route_test_state());
        let desc = be::Descriptor::from_str(TESTNET_DESC, Network::LiquidTestnet).unwrap();
        let single = desc.into_single_descriptors().unwrap().remove(0);
        let expected: Vec<_> = (0..10)
            .map(|i| {
                let script_pubkey = single.script_pubkey_at_derivation_index(i).unwrap();
                state.store.hash(&script_pubkey)
            })
            .collect();

        // Indexes 3 and 4 are cached, the others are derived.
        let (scripts, _) = derive_script_hashes_batch(&state, &single, 3, 2, &mut budget())
            .await
            .unwrap();
        assert_eq!(scripts, expected[3..5]);
        let (scripts, _) = derive_script_hashes_batch(&state, &single, 0, 10, &mut budget())
            .await
            .unwrap();
        assert_eq!(scripts, expected);

        // Every index is now cached.
        let (scripts, duration) = derive_script_hashes_batch(&state, &single, 0, 10, &mut budget())
            .await
            .unwrap();
        assert_eq!(scripts, expected);
        assert_eq!(duration, Duration::ZERO);
    }

    /// A budget never exhausted
    fn budget() -> DerivationBudget {
        DerivationBudget::new(usize::MAX)
    }

    #[tokio::test]
    async fn derivation_budget_counts_indexes_not_cached() {
        let state = Arc::new(route_test_state());
        let xpub = "tpubDC8msFGeGuwnKG9Upg7DM2b4DaRqg3CUZa5g8v2SRQ6K4NSkxUgd7HsL2XVWbVm39yBA4LAxysQAm397zwQSQoQgewGiYZqrA9DsP4zbQ1M";
        let two_keys = format!("elwsh(multi(1,{xpub}/0/*,{xpub}/1/*))");
        let desc = be::Descriptor::from_str(&two_keys, Network::LiquidTestnet).unwrap();

        // 20 indexes, whatever the number of keys of the descriptor
        let mut budget = DerivationBudget::new(20);
        derive_script_hashes_batch(&state, &desc, 0, 20, &mut budget)
            .await
            .unwrap();
        assert_eq!(budget.remaining, 0);

        // Cached indexes are free.
        derive_script_hashes_batch(&state, &desc, 0, 20, &mut budget)
            .await
            .unwrap();

        // One index more is refused, before deriving it.
        let err = derive_script_hashes_batch(&state, &desc, 0, 21, &mut budget)
            .await
            .unwrap_err();
        assert_eq!(err, Error::TooManyDerivations);
        let key = DerivationCache::hash(&desc.to_string(), 20);
        assert_eq!(state.derivation_cache.lock().await.get(key), None);
    }

    #[tokio::test]
    async fn waterfalls_scan_bounded_by_derivation_budget() {
        let desc = be::Descriptor::from_str(TESTNET_DESC, Network::LiquidTestnet).unwrap();
        let request = |to_index| {
            WaterfallRequest::Descriptor(DescriptorRequest {
                descriptor: desc.clone(),
                page: 0,
                to_index,
                utxo_only: false,
                sign: false,
            })
        };
        let scan = |state, to_index| async move {
            scan_waterfalls(
                &state,
                &request(to_index),
                WithTip::No,
                Network::LiquidTestnet,
            )
            .await
            .map(|_| ())
        };

        let state_with_budget = |max_derivations_per_request| {
            let mut state = route_test_state();
            state.max_derivations_per_request = max_derivations_per_request;
            Arc::new(state)
        };

        // Without history the scan stops after the first 20 indexes of each path.
        let state = state_with_budget(40);
        assert_eq!(scan(Arc::clone(&state), 0).await, Ok(()));
        // They are cached now, the same scan is free.
        assert_eq!(scan(state, 0).await, Ok(()));

        // Scanning up to index 100 of both paths derives 200 indexes.
        assert_eq!(
            scan(state_with_budget(199), 100).await,
            Err(Error::TooManyDerivations)
        );
        assert_eq!(scan(state_with_budget(200), 100).await, Ok(()));
    }

    #[tokio::test]
    async fn derivation_batch_of_descriptor_without_wildcard_has_one_script() {
        let state = Arc::new(route_test_state());
        let desc = be::Descriptor::from_str(
            "elwpkh(02e18f242c8b0b589bfffeac30e1baa80a60933a649c7fb0f1103e78fbf58aa0ed)",
            Network::LiquidTestnet,
        )
        .unwrap();
        let (scripts, _) = derive_script_hashes_batch(&state, &desc, 0, GAP_LIMIT, &mut budget())
            .await
            .unwrap();
        assert_eq!(scripts.len(), 1);
    }

    /// Records `max_used_index` for every path of `desc`, as a previous scan would.
    async fn record_max_used_index(state: &State, desc: &be::Descriptor, max_used_index: u32) {
        for single in desc.clone().into_single_descriptors().unwrap() {
            let id = string_hash(&single.normalized_id_string());
            state
                .record_descriptor_scan_max_used_index(id, Some(max_used_index))
                .await;
        }
    }

    /// Whether index 0 of any path of `desc` is in the derivation cache.
    async fn first_index_derived(state: &State, desc: &be::Descriptor) -> bool {
        let mut cache = state.derivation_cache.lock().await;
        desc.clone()
            .into_single_descriptors()
            .unwrap()
            .iter()
            .any(|single| {
                cache
                    .get(DerivationCache::hash(&single.to_string(), 0))
                    .is_some()
            })
    }

    #[tokio::test]
    async fn subscribe_refused_before_deriving() {
        let desc = be::Descriptor::from_str(TESTNET_DESC, Network::LiquidTestnet).unwrap();

        // 2 paths of 30 + 21 scripts are over the limit of 100, and fit the cache of the test
        // state: deriving them before refusing would leave them there.
        let state = Arc::new(route_test_state());
        record_max_used_index(&state, &desc, 30).await;
        let err = subscribe_descriptor(&state, desc.clone())
            .await
            .unwrap_err();
        assert_eq!(err, Error::Subscription(SubscriptionError::TooManyScripts));
        assert!(!first_index_derived(&state, &desc).await);

        // Refused as quickly with a much higher index.
        let state = Arc::new(route_test_state());
        record_max_used_index(&state, &desc, 10_000_000).await;
        let err = subscribe_descriptor(&state, desc.clone())
            .await
            .unwrap_err();
        assert_eq!(err, Error::Subscription(SubscriptionError::TooManyScripts));
        assert!(!first_index_derived(&state, &desc).await);
    }

    #[tokio::test]
    async fn subscribe_refused_before_scanning() {
        let desc = be::Descriptor::from_str(TESTNET_DESC, Network::LiquidTestnet).unwrap();

        // 2 paths watch at least 2 * GAP_LIMIT scripts, over this limit whatever the history.
        let state = Arc::new(route_test_state_with_max_scripts(
            2 * GAP_LIMIT as usize - 1,
        ));
        let err = subscribe_descriptor(&state, desc.clone())
            .await
            .unwrap_err();
        assert_eq!(err, Error::Subscription(SubscriptionError::TooManyScripts));

        // Scanning would have recorded the highest used index of each path.
        for single in desc.clone().into_single_descriptors().unwrap() {
            let id = string_hash(&single.normalized_id_string());
            assert_eq!(state.descriptor_max_used_index(id).await, None);
        }
        assert!(!first_index_derived(&state, &desc).await);
    }

    #[tokio::test]
    async fn subscribe_script_limit_counts_every_path() {
        // The test state allows 100 scripts, `<0;1>` watches max_used_index + 21 per path.
        let desc = be::Descriptor::from_str(TESTNET_DESC, Network::LiquidTestnet).unwrap();

        let state = Arc::new(route_test_state());
        record_max_used_index(&state, &desc, 29).await;
        assert!(subscribe_descriptor(&state, desc.clone()).await.is_ok());

        let state = Arc::new(route_test_state());
        record_max_used_index(&state, &desc, 30).await;
        let err = subscribe_descriptor(&state, desc).await.unwrap_err();
        assert_eq!(err, Error::Subscription(SubscriptionError::TooManyScripts));
    }

    #[test]
    fn bad_input_is_a_bad_request() {
        let key = age::x25519::Identity::generate();
        let status = |err: Error| error_status(&err);

        // A malformed address on liquid and on bitcoin, and one of another network
        let err = parse_query("addresses=ciao", &key, false, 100, Network::Liquid).unwrap_err();
        assert_eq!(status(err), StatusCode::BAD_REQUEST);
        let err = parse_query("addresses=ciao", &key, false, 100, Network::Bitcoin).unwrap_err();
        assert_eq!(status(err), StatusCode::BAD_REQUEST);
        let mainnet = "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2";
        let err = parse_query(
            &format!("addresses={mainnet}"),
            &key,
            true,
            100,
            Network::BitcoinTestnet,
        )
        .unwrap_err();
        assert_eq!(err, Error::WrongNetwork);
        assert_eq!(status(err), StatusCode::BAD_REQUEST);

        // A body of POST /tx that is not utf8, not hex, or hex but not a transaction
        for body in [&[0xff, 0xfe][..], b"not hex", b"00", b""] {
            let err = parse_broadcast_body(body, Network::Bitcoin).unwrap_err();
            assert_eq!(err, Error::InvalidTx, "body {body:?}");
            assert_eq!(status(err), StatusCode::BAD_REQUEST);
        }
    }

    /// A fake node answering every request with `body`, once `hold` is given a permit, or after
    /// 100ms without `hold`. It counts the requests it started and how many are in flight.
    struct FakeNode {
        addr: std::net::SocketAddr,
        started: Arc<std::sync::atomic::AtomicUsize>,
        max_in_flight: Arc<std::sync::atomic::AtomicUsize>,
        hold: Option<Arc<tokio::sync::Semaphore>>,
        status: Arc<std::sync::atomic::AtomicU16>,
    }

    impl FakeNode {
        fn set_status(&self, status: u16) {
            self.status
                .store(status, std::sync::atomic::Ordering::SeqCst);
        }

        fn started(&self) -> usize {
            self.started.load(std::sync::atomic::Ordering::SeqCst)
        }

        async fn wait_started(&self, n: usize) {
            tokio::time::timeout(Duration::from_secs(5), async {
                while self.started() < n {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            })
            .await
            .expect("the node did not receive the requests");
        }
    }

    async fn spawn_fake_node(body: String, hold: bool) -> FakeNode {
        spawn_fake_node_with(move |_| body.clone(), hold).await
    }

    /// `body` gives the body of the response from the request, in lowercase.
    async fn spawn_fake_node_with(
        body: impl Fn(&str) -> String + Send + Sync + 'static,
        hold: bool,
    ) -> FakeNode {
        use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let status = Arc::new(AtomicU16::new(200));
        let started = Arc::new(AtomicUsize::new(0));
        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_in_flight = Arc::new(AtomicUsize::new(0));
        let hold = hold.then(|| Arc::new(tokio::sync::Semaphore::new(0)));
        let body = Arc::new(body);
        let node = FakeNode {
            addr,
            started: started.clone(),
            max_in_flight: max_in_flight.clone(),
            hold: hold.clone(),
            status: status.clone(),
        };
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let (started, in_flight, max_in_flight, hold, body, status) = (
                    started.clone(),
                    in_flight.clone(),
                    max_in_flight.clone(),
                    hold.clone(),
                    body.clone(),
                    status.clone(),
                );
                tokio::spawn(async move {
                    // read the headers and the body
                    let mut req = Vec::new();
                    let mut buf = [0u8; 1024];
                    loop {
                        let text = String::from_utf8_lossy(&req).to_lowercase();
                        if let Some((head, rest)) = text.split_once("\r\n\r\n") {
                            let len = head
                                .lines()
                                .find_map(|l| l.strip_prefix("content-length: "))
                                .map_or(0, |l| l.trim().parse::<usize>().unwrap());
                            if rest.len() >= len {
                                break;
                            }
                        }
                        match socket.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => req.extend_from_slice(&buf[..n]),
                        }
                    }
                    started.fetch_add(1, Ordering::SeqCst);
                    let now = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                    max_in_flight.fetch_max(now, Ordering::SeqCst);
                    match hold {
                        Some(hold) => hold.acquire().await.unwrap().forget(),
                        None => tokio::time::sleep(Duration::from_millis(100)).await,
                    }
                    in_flight.fetch_sub(1, Ordering::SeqCst);
                    let body = body(&String::from_utf8_lossy(&req).to_lowercase());
                    let response = format!(
                        "HTTP/1.1 {} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        status.load(Ordering::SeqCst),
                        body.len()
                    );
                    let _ = socket.write_all(response.as_bytes()).await;
                });
            }
        });
        node
    }

    /// Serve `infallible_route` on loopback with a client of the node allowing `max_requests`
    /// concurrent requests, returns the address.
    async fn spawn_route_server(
        node: &FakeNode,
        max_requests: usize,
        deadline: Duration,
    ) -> (std::net::SocketAddr, Arc<State>) {
        use std::io::Write;

        let mut rpc_user_password_file = tempfile::NamedTempFile::new().unwrap();
        write!(rpc_user_password_file, "user:pass").unwrap();
        let args = crate::server::Arguments {
            network: Network::Bitcoin,
            node_url: Some(format!("http://{}", node.addr)),
            rpc_user_password_file: Some(rpc_user_password_file.path().to_path_buf()),
            request_timeout_seconds: 30,
            ..Default::default()
        };
        let client = Arc::new(NodeClient::new(
            Client::new(&args).unwrap(),
            max_requests,
            deadline,
        ));
        let state = Arc::new(route_test_state());
        let served_state = state.clone();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (state, client) = (state.clone(), client.clone());
                tokio::spawn(async move {
                    let service = hyper::service::service_fn(move |req| {
                        let (state, client) = (state.clone(), client.clone());
                        async move {
                            infallible_route(&state, &client, req, Network::Bitcoin, false, false)
                                .await
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        (server_addr, served_state)
    }

    /// Only `--max-node-requests` requests are made to the node at the same time, the others
    /// wait for one to finish, and none is blocked by a slow one.
    #[tokio::test]
    async fn node_requests_of_handlers_are_bounded() {
        let tx = bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn::default()],
            output: vec![bitcoin::TxOut {
                value: bitcoin::Amount::ZERO,
                script_pubkey: bitcoin::ScriptBuf::new(),
            }],
        };
        let body = format!(
            r#"{{"result":"{}","error":null,"id":"x"}}"#,
            tx.compute_txid()
        );
        let node = spawn_fake_node(body, true).await;
        let (server_addr, _) = spawn_route_server(&node, 2, Duration::from_secs(30)).await;

        let tx_hex = bitcoin::consensus::encode::serialize_hex(&tx);
        let url = format!("http://{server_addr}/tx");
        let http = reqwest::Client::new();
        let requests: Vec<_> = (0..3)
            .map(|_| {
                let (http, url, tx_hex) = (http.clone(), url.clone(), tx_hex.clone());
                tokio::spawn(async move { http.post(&url).body(tx_hex).send().await })
            })
            .collect();

        // two requests reach the node together, the third waits for a permit
        node.wait_started(2).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(node.started(), 2);

        // it is sent as soon as one of them finishes
        node.hold.as_ref().unwrap().add_permits(1);
        node.wait_started(3).await;
        node.hold.as_ref().unwrap().add_permits(2);
        for request in requests {
            assert_eq!(request.await.unwrap().unwrap().status(), 200);
        }
        assert_eq!(
            node.max_in_flight.load(std::sync::atomic::Ordering::SeqCst),
            2
        );
    }

    /// A burst of requests finding the fee estimates expired makes a single request to the node.
    #[tokio::test]
    async fn concurrent_fee_estimates_misses_make_one_node_request() {
        let node = spawn_fake_node("[]".to_string(), false).await;
        let (server_addr, _) = spawn_route_server(&node, 8, Duration::from_secs(30)).await;

        let url = format!("http://{server_addr}/fee-estimates");
        let http = reqwest::Client::new();
        let (a, b, c) = tokio::join!(
            http.get(&url).send(),
            http.get(&url).send(),
            http.get(&url).send()
        );
        for response in [a, b, c] {
            assert_eq!(response.unwrap().status(), 200);
        }
        assert_eq!(node.started(), 1);
    }

    #[tokio::test]
    async fn tx_status_checks_the_indexed_chain() {
        let hash = |n: u8| BlockHash::from_str(&format!("{n:064x}")).unwrap();
        // 0xa is in the mempool, 0xb in block 1, 0xc in a stale block, and 0xd in a block becoming
        // stale after the first request, which moves it to the mempool
        let path = |n: u8| format!("/rest/tx/{n:064x}.json");
        let moved = std::sync::atomic::AtomicBool::new(false);
        let node = spawn_fake_node_with(
            move |req| {
                let in_block = |n: u8| format!(r#"{{"blockhash":"{}"}}"#, hash(n));
                if req.contains(&path(0xb)) {
                    in_block(1)
                } else if req.contains(&path(0xc))
                    || req.contains(&path(0xd))
                        && !moved.swap(true, std::sync::atomic::Ordering::SeqCst)
                {
                    in_block(2)
                } else if req.contains("/rest/tx/") {
                    "{}".to_string()
                } else if req.contains(&hash(1).to_string()) {
                    format!(r#"[{{"hash":"{}","height":1,"time":7}}]"#, hash(1))
                } else {
                    "[]".to_string()
                }
            },
            true,
        )
        .await;
        node.hold.as_ref().unwrap().add_permits(100);
        let (server_addr, state) = spawn_route_server(&node, 8, Duration::from_millis(300)).await;
        let get = |txid: String| async move {
            let url = format!("http://{server_addr}/tx/{txid}/status");
            let response = reqwest::get(url).await.unwrap();
            let status = response.status().as_u16();
            let cache = response.headers().get(CACHE_CONTROL).cloned();
            let body = response.text().await.unwrap();
            let cache = cache.map(|c| c.to_str().unwrap().to_string());
            (status, body, cache)
        };
        let tx = |n: u8| get(format!("{n:064x}"));
        let block = |height, n| crate::store::BlockMeta::new(height, hash(n), 0);
        let no_store = Some("no-store".to_string());
        let unconfirmed = (200, r#"{"confirmed":false}"#.to_string(), no_store.clone());
        let not_found = (404, "CannotFindTx".to_string(), no_store.clone());

        assert_eq!(tx(0xa).await, unconfirmed);
        assert_eq!(tx(0xc).await, not_found);
        assert_eq!(tx(0xd).await, unconfirmed);

        // the node is ahead of the index
        state.set_hash_ts(&block(0, 0)).await;
        assert_eq!(tx(0xb).await, unconfirmed);

        // cached for long only when the block is too deep to be reorged out
        let confirmed = |cache: &str| {
            let block_hash = hash(1);
            let body = format!(
                r#"{{"confirmed":true,"block_height":1,"block_hash":"{block_hash}","block_time":7}}"#
            );
            (200, body, Some(cache.to_string()))
        };
        for tip in 1..=6 {
            state.set_hash_ts(&block(tip, tip as u8)).await;
            assert_eq!(tx(0xb).await, confirmed("public, max-age=5"));
        }
        state.set_hash_ts(&block(7, 7)).await;
        assert_eq!(tx(0xb).await, confirmed(IMMUTABLE_CACHE_CONTROL));

        for status in [500, 503] {
            node.set_status(status);
            let unavailable = (503, "NodeUnavailable".to_string(), no_store.clone());
            assert_eq!(tx(0xb).await, unavailable);
        }
        node.set_status(404);
        assert_eq!(tx(0xb).await, not_found);
        assert_eq!(get("abc".to_string()).await.0, 400);
    }

    #[tokio::test]
    async fn raw_tx_has_its_block_when_final() {
        let tx = bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn::default()],
            output: vec![],
        };
        let (raw, hex) = (
            bitcoin::consensus::serialize(&tx),
            bitcoin::consensus::encode::serialize_hex(&tx),
        );
        let txid = tx.compute_txid();
        let hash = |n: u32| BlockHash::from_str(&format!("{n:064x}")).unwrap();

        // the reply of the node, to the RPC
        let reply = Arc::new(std::sync::Mutex::new(String::new()));
        let served = reply.clone();
        let node = spawn_fake_node_with(
            move |req| {
                assert!(req.contains("getrawtransaction"), "{req}");
                served.lock().unwrap().clone()
            },
            true,
        )
        .await;
        node.hold.as_ref().unwrap().add_permits(100);
        let (server_addr, state) = spawn_route_server(&node, 8, Duration::from_millis(300)).await;
        let url = &format!("http://{server_addr}/tx/{txid}/raw");
        let get = || async move {
            let response = reqwest::get(url).await.unwrap();
            let headers = response.headers().clone();
            let header = |name: &str| headers.get(name).map(|v| v.to_str().unwrap().to_string());
            let block = ["x-block-height", "x-block-hash", "x-block-time"].map(header);
            let cache = header("cache-control").unwrap();
            let status = response.status().as_u16();
            (status, response.bytes().await.unwrap(), cache, block)
        };
        let set_result = |fields: String| {
            *reply.lock().unwrap() =
                format!(r#"{{"result":{{"hex":"{hex}"{fields}}},"error":null,"id":"x"}}"#);
        };
        let in_block = |n: u32, confirmations: u32| {
            let block_hash = hash(n);
            set_result(format!(
                r#","blockhash":"{block_hash}","confirmations":{confirmations},"blocktime":7"#
            ));
        };
        let without_block = (
            200,
            Bytes::from(raw.clone()),
            "public, max-age=5".to_string(),
            [None, None, None],
        );
        let block_1 = [
            Some("1".to_string()),
            Some(hash(1).to_string()),
            Some("7".to_string()),
        ];
        let with_block = (
            200,
            Bytes::from(raw),
            IMMUTABLE_CACHE_CONTROL.to_string(),
            block_1,
        );

        // in the mempool
        set_result(String::new());
        assert_eq!(get().await, without_block);

        // nothing indexed yet, then recent
        in_block(1, 6);
        assert_eq!(get().await, without_block);
        for height in 0..=6 {
            let meta = crate::store::BlockMeta::new(height, hash(height), 0);
            state.set_hash_ts(&meta).await;
        }
        assert_eq!(get().await, without_block);

        // the node is a block ahead, but it's the depth in the index that counts
        in_block(1, 7);
        assert_eq!(get().await, without_block);
        let meta = crate::store::BlockMeta::new(7, hash(7), 0);
        state.set_hash_ts(&meta).await;
        assert_eq!(get().await, with_block);

        // stale for the node, not in the indexed chain
        let stale = hash(1);
        set_result(format!(r#","blockhash":"{stale}","confirmations":0"#));
        assert_eq!(get().await, without_block);
        in_block(99, 7);
        assert_eq!(get().await, without_block);

        // every response took a single request to the node
        assert_eq!(node.started(), 7);
    }

    #[tokio::test]
    async fn raw_tx_rpc_errors() {
        let reply = Arc::new(std::sync::Mutex::new(String::new()));
        let served = reply.clone();
        let node = spawn_fake_node_with(move |_| served.lock().unwrap().clone(), true).await;
        node.hold.as_ref().unwrap().add_permits(100);
        let (server_addr, _) = spawn_route_server(&node, 8, Duration::from_millis(300)).await;
        let url = format!("http://{server_addr}/tx/{}/raw", "00".repeat(32));

        // the node answers the errors of the RPC with a 500
        node.set_status(500);
        for (code, status, body) in [
            (-5, 404, "CannotFindTx"),
            (-1, 503, "NodeUnavailable"),
            (-28, 503, "NodeUnavailable"),
        ] {
            *reply.lock().unwrap() = format!(
                r#"{{"result":null,"error":{{"code":{code},"message":"failure"}},"id":"x"}}"#
            );
            let response = reqwest::get(&url).await.unwrap();
            assert_eq!(response.status(), status);
            assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
            assert_eq!(response.text().await.unwrap(), body);
        }
    }

    /// The RPC refuses to return the genesis coinbase, REST returns it if it's indexed.
    #[tokio::test]
    async fn raw_genesis_coinbase_comes_from_rest() {
        // the body is served as text: a transaction whose bytes are all ascii
        let raw = String::from_utf8(bitcoin::consensus::serialize(&bitcoin::Transaction {
            version: bitcoin::transaction::Version::ONE,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: bitcoin::OutPoint {
                    txid: bitcoin::Txid::from_str(&"00".repeat(32)).unwrap(),
                    vout: 0,
                },
                sequence: bitcoin::Sequence::ZERO,
                ..Default::default()
            }],
            output: vec![],
        }))
        .unwrap();
        let body = raw.clone();
        let node = spawn_fake_node_with(
            move |req| {
                if req.contains("/rest/tx/") {
                    return body.clone();
                }
                let message = "The genesis block coinbase is not considered an ordinary \
                               transaction and cannot be retrieved";
                format!(r#"{{"result":null,"error":{{"code":-5,"message":"{message}"}}}}"#)
            },
            false,
        )
        .await;
        let (server_addr, _) = spawn_route_server(&node, 1, Duration::from_secs(5)).await;
        let url = format!("http://{server_addr}/tx/{}/raw", "00".repeat(32));
        let response = reqwest::get(url).await.unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(response.text().await.unwrap(), raw);
        assert_eq!(node.started(), 2);
    }

    /// The txids of a block are requested once for all its transactions, and a cached block is
    /// still checked against the indexed chain.
    #[tokio::test]
    async fn merkle_proofs_reuse_block_txids() {
        use crate::server::merkle_proof::BlockTxidsCache;

        let hash = |n: u8| BlockHash::from_str(&format!("{n:064x}")).unwrap();
        let (tx_a, tx_b) = (format!("{:064x}", 0xa), format!("{:064x}", 0xb));
        // the same body answers both the request of the tx and the one of the block
        let body = format!(
            r#"{{"blockhash":"{}","height":1,"tx":["{tx_a}","{tx_b}"]}}"#,
            hash(1)
        );
        // permits for all the requests, to have the answers without delay
        let node = spawn_fake_node(body, true).await;
        node.hold.as_ref().unwrap().add_permits(100);
        let (server_addr, state) = spawn_route_server(&node, 8, Duration::from_millis(300)).await;
        let get = |txid: &str| reqwest::get(format!("http://{server_addr}/tx/{txid}/merkle-proof"));
        let block = |height, n| crate::store::BlockMeta::new(height, hash(n), 0);
        state.set_hash_ts(&block(0, 0)).await;

        // the block isn't indexed yet
        let response = get(&tx_a).await.unwrap();
        assert_eq!(response.status(), 404);
        assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
        assert_eq!(response.text().await.unwrap(), "TxNotConfirmed");
        assert_eq!(node.started(), 2);

        state.set_hash_ts(&block(1, 1)).await;
        for (pos, txid, sibling) in [(0, &tx_a, &tx_b), (1, &tx_b, &tx_a)] {
            let response = get(txid).await.unwrap();
            assert_eq!(response.status(), 200);
            assert_eq!(response.headers()[CACHE_CONTROL], "public, max-age=5");
            assert_eq!(
                response.text().await.unwrap(),
                format!(r#"{{"block_height":1,"merkle":["{sibling}"],"pos":{pos}}}"#)
            );
        }
        // one more request for each tx, none for the block
        assert_eq!(node.started(), 4);

        // immutable only when the block is too deep to be reorged out
        for (tip, cache) in [(6, "public, max-age=5"), (7, IMMUTABLE_CACHE_CONTROL)] {
            for height in 2..=tip {
                state.set_hash_ts(&block(height, height as u8)).await;
            }
            let response = get(&tx_a).await.unwrap();
            assert_eq!(response.headers()[CACHE_CONTROL], cache);
        }

        // a block without the requested tx is an inconsistent answer of the node, it's not cached
        *state.block_txids_cache.lock().await = BlockTxidsCache::new(2);
        for started in [8, 10] {
            assert_eq!(get(&"c".repeat(64)).await.unwrap().status(), 503);
            assert_eq!(node.started(), started);
        }

        // the block is reorged out
        assert_eq!(get(&tx_a).await.unwrap().status(), 200);
        state.set_hash_ts(&block(1, 2)).await;
        assert_eq!(get(&tx_a).await.unwrap().status(), 404);

        for status in [500, 503] {
            node.set_status(status);
            let response = get(&tx_a).await.unwrap();
            assert_eq!(response.status(), 503);
            assert_eq!(response.headers()[header::RETRY_AFTER], "1");
        }
        node.set_status(404);
        let response = get(&tx_a).await.unwrap();
        assert_eq!(response.status(), 404);
        assert_eq!(response.text().await.unwrap(), "CannotFindTx");
        assert_eq!(get("abc").await.unwrap().status(), 400);
    }

    #[tokio::test]
    async fn refused_subscriptions_have_their_status() {
        let desc = be::Descriptor::from_str(TESTNET_DESC, Network::LiquidTestnet).unwrap();

        // The maximum of active subscriptions is reached: the server may serve it later
        let state = Arc::new(route_test_state_with_subscription_limits(1, 100));
        let _first = subscribe_descriptor(&state, desc.clone()).await.unwrap();
        let err = subscribe_descriptor(&state, desc.clone())
            .await
            .unwrap_err();
        assert_eq!(
            err,
            Error::Subscription(SubscriptionError::TooManySubscriptions)
        );
        let response = error_resp(error_status(&err), &err);
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.headers()[header::RETRY_AFTER], "10");

        // Too many scripts for the subscription: a limit of the request
        let state = Arc::new(route_test_state_with_subscription_limits(100, 10));
        let err = subscribe_descriptor(&state, desc).await.unwrap_err();
        assert_eq!(err, Error::Subscription(SubscriptionError::TooManyScripts));
        assert_eq!(error_status(&err), StatusCode::BAD_REQUEST);
        assert!(!error_resp(error_status(&err), &err)
            .headers()
            .contains_key(header::RETRY_AFTER));
        assert_eq!(
            error_status(&Error::Subscription(SubscriptionError::Empty)),
            StatusCode::BAD_REQUEST
        );
    }

    const PAGED_ADDRESS: &str = "ex1qq6krj23yx9s4xjeas453huxx8azrk942qrxsvh";

    /// A state with `max_txs_seen`, where `PAGED_ADDRESS` received `confirmed` confirmed txs and
    /// `unconfirmed` mempool txs. Returns the state and the txids, oldest first.
    async fn state_with_paged_history(
        max_txs_seen: usize,
        confirmed: u8,
        unconfirmed: u8,
    ) -> (Arc<State>, Vec<crate::be::Txid>) {
        let state = Arc::new(route_test_state_with_limits(100, 100, max_txs_seen));
        let address = be::Address::from_str(PAGED_ADDRESS, Network::Liquid).unwrap();
        let script_hash = state.store.hash(address.script_pubkey().as_bytes());
        let txid = |n: u8| crate::be::Txid::from_str(&format!("{n:064x}")).unwrap();

        let txids: Vec<_> = (1..=confirmed + unconfirmed).map(txid).collect();
        let (confirmed_txids, mempool_txids) = txids.split_at(confirmed as usize);
        for (height, txid) in (1..).zip(confirmed_txids) {
            let block_hash = BlockHash::from_str(&format!("{height:064x}")).unwrap();
            let history =
                BTreeMap::from([(script_hash, vec![TxSeen::new(*txid, height, V::Vout(0))])]);
            let utxos = BTreeMap::from([(crate::OutPoint::new(*txid, 0), script_hash)]);
            state
                .store
                .update(
                    &crate::store::BlockMeta::new(height, block_hash, 0),
                    vec![],
                    history,
                    utxos,
                )
                .unwrap();
        }
        let txs: Vec<_> = mempool_txids
            .iter()
            .map(|txid| (*txid, be::MempoolTx::from_parts(vec![], vec![script_hash])))
            .collect();
        let txs: Vec<_> = txs.iter().map(|(txid, tx)| (*txid, tx)).collect();
        state.mempool.lock().await.update(&[], &txs, &[]);
        (state, txids)
    }

    /// Scans `PAGED_ADDRESS`, returns its txids and the `has_more` of the response
    async fn scan_paged_address(
        state: &Arc<State>,
        page: u16,
        utxo_only: bool,
    ) -> Result<(Vec<crate::be::Txid>, Vec<String>), Error> {
        let query = format!("addresses={PAGED_ADDRESS}&page={page}&utxo_only={utxo_only}");
        let inputs = parse_query(
            &query,
            &state.key,
            false,
            state.max_addresses,
            Network::Liquid,
        )?;
        let scan = scan_waterfalls(state, &inputs, WithTip::No, Network::Liquid).await?;
        let txids = scan.map["addresses"][0]
            .iter()
            .map(|tx_seen| tx_seen.txid)
            .collect();
        Ok((txids, scan.has_more))
    }

    /// The mempool entries of a script count toward `--max-txs-seen`: a script over it with
    /// them is listed in `has_more`, and the next address page returns the rest.
    #[tokio::test]
    async fn mempool_entries_count_toward_history_cap() {
        let (state, txids) = state_with_paged_history(4, 2, 3).await;

        let (page_0, has_more) = scan_paged_address(&state, 0, false).await.unwrap();
        assert_eq!(page_0, txids[..4]);
        assert_eq!(has_more, vec![PAGED_ADDRESS.to_string()]);

        let (page_1, has_more) = scan_paged_address(&state, 1, false).await.unwrap();
        assert_eq!(page_1, txids[4..]);
        assert!(has_more.is_empty());

        // `/address/:address/txs` returns the first page, mempool included
        let address = be::Address::from_str(PAGED_ADDRESS, Network::Liquid).unwrap();
        let response = handle_single_address(&state, &address).await.unwrap();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let heights: Vec<_> = body
            .as_array()
            .unwrap()
            .iter()
            .map(|tx| tx["status"]["block_height"].as_i64().unwrap())
            .collect();
        assert_eq!(heights, vec![1, 2, -1, -1]);
    }

    /// `utxo_only` refuses a script whose history, mempool included, exceeds the default
    /// `--max-txs-seen`.
    #[tokio::test]
    async fn utxo_only_counts_mempool_entries() {
        let max_txs_seen = super::super::DEFAULT_MAX_TXS_SEEN;
        assert_eq!(max_txs_seen, 25);

        let (state, txids) = state_with_paged_history(max_txs_seen, 20, 5).await;
        let (utxos, has_more) = scan_paged_address(&state, 0, true).await.unwrap();
        assert_eq!(utxos, txids);
        assert!(has_more.is_empty());

        let (state, _) = state_with_paged_history(max_txs_seen, 20, 6).await;
        let err = scan_paged_address(&state, 0, true).await.unwrap_err();
        assert_eq!(err, Error::UtxoOnlyHistoryTooLarge);
    }

    /// A large response is encoded and signed on the blocking pool, with the same result as
    /// inline.
    #[tokio::test]
    async fn large_response_encoded_off_runtime() {
        let state = Arc::new(route_test_state());
        let txid = crate::be::Txid::all_zeros();
        let scripts = vec![vec![TxSeen::new(txid, 1, V::Undefined); 100]; 101];
        let entries = 100 * 101;
        assert!(entries > LARGE_RESPONSE_ENTRIES);
        let response = || WaterfallResponse {
            txs_seen: BTreeMap::from([("addresses".to_string(), scripts.clone())]),
            page: 0,
            tip: None,
            tip_meta: None,
            has_more: None,
        };

        for cbor in [false, true] {
            let (inline, _) = encode_and_sign(&state, &response(), cbor, false);
            let (bytes, m) = encode_waterfalls(&state, response(), entries, cbor, true)
                .await
                .unwrap();
            assert_eq!(bytes, inline);
            let m = m.expect("signed when asked");
            let expected = sign_response(&state.secp, &state.wif_key, &inline);
            assert_eq!(
                m.signature,
                expected.to_msg_sig_address(state.address()).signature
            );
        }
    }

    /// The subscription stream is marked to give back the connection permit, and closes the
    /// connection.
    #[tokio::test]
    async fn subscription_response_gives_back_connection() {
        let desc = be::Descriptor::from_str(TESTNET_DESC, Network::LiquidTestnet).unwrap();
        let state = Arc::new(route_test_state());
        let response = handle_subscribe_req(&state, desc).await.unwrap();
        assert!(response.extensions().get::<SubscriptionStream>().is_some());
        assert_eq!(response.headers()[header::CONNECTION], "close");
    }

    #[test]
    fn too_many_connections_response() {
        let response = too_many_connections_resp(true);
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.headers()[header::RETRY_AFTER], "1");
        assert_eq!(response.headers()[header::CONNECTION], "close");
        assert_eq!(
            response.headers()[header::ACCESS_CONTROL_EXPOSE_HEADERS],
            "Retry-After, X-Block-Height, X-Block-Hash, X-Block-Time"
        );
        assert!(response.extensions().get::<SubscriptionStream>().is_none());
    }

    /// A node answering 503 for ever does not hold the permits of the handlers: the requests
    /// give up after the deadline with a 503, even when they have to wait for a permit.
    #[tokio::test]
    async fn node_unavailable_releases_the_permit() {
        let node = spawn_fake_node(String::new(), false).await;
        node.set_status(503);
        let (server_addr, _) = spawn_route_server(&node, 1, Duration::from_millis(150)).await;

        let txid = "00".repeat(32);
        let urls = [
            format!("http://{server_addr}/tx/{txid}/raw"),
            format!("http://{server_addr}/block/{txid}/header"),
        ];
        let http = &reqwest::Client::new();
        let requests = urls.iter().map(|url| async move {
            tokio::time::timeout(Duration::from_secs(5), http.get(url).send())
                .await
                .expect("the request is still waiting for the node")
                .unwrap()
        });
        for response in futures_util::future::join_all(requests).await {
            assert_eq!(response.status(), 503);
            assert_eq!(response.headers()["retry-after"], "1");
        }
    }

    /// Only what the node does not know is a 404: a client can take it as not existing, and must
    /// not when the node is failing.
    #[tokio::test]
    async fn not_found_is_not_a_node_failure() {
        // the empty body is what the node answers, with a 200, for an unknown header
        let node = spawn_fake_node(String::new(), false).await;
        let (server_addr, _) = spawn_route_server(&node, 1, Duration::from_secs(5)).await;
        let hash = "00".repeat(32);
        let get = |path: String| async move {
            let response = reqwest::get(format!("http://{server_addr}{path}"));
            let response = response.await.unwrap();
            let retry_after = response.headers().contains_key("retry-after");
            let status = response.status().as_u16();
            (status, retry_after, response.text().await.unwrap())
        };
        let tx = format!("/tx/{hash}/raw");
        let header = format!("/block/{hash}/header");
        let header_not_found = (404, false, "CannotFindBlockHeader".to_string());
        let unavailable = (503, true, "NodeUnavailable".to_string());

        assert_eq!(get(header.clone()).await, header_not_found);

        node.set_status(404);
        assert_eq!(get(header.clone()).await, header_not_found);
        // not the answer of the RPC to an unknown transaction
        assert_eq!(get(tx.clone()).await, unavailable);

        node.set_status(500);
        assert_eq!(get(tx).await, unavailable);
        assert_eq!(get(header).await, unavailable);
    }

    /// The deadline includes the wait for a permit: with every permit held, a request gives up
    /// after the deadline with a 503 without reaching the node.
    #[tokio::test]
    async fn node_deadline_includes_the_wait_for_a_permit() {
        let tx = bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn::default()],
            output: vec![],
        };
        let body = format!(
            r#"{{"result":"{}","error":null,"id":"x"}}"#,
            tx.compute_txid()
        );
        let node = spawn_fake_node(body, true).await;
        let (server_addr, _) = spawn_route_server(&node, 1, Duration::from_millis(150)).await;
        let http = reqwest::Client::new();

        // A broadcast, not bounded by the deadline, holds the only permit until the node answers
        let holder = tokio::spawn({
            let (http, url) = (http.clone(), format!("http://{server_addr}/tx"));
            let tx_hex = bitcoin::consensus::encode::serialize_hex(&tx);
            async move { http.post(&url).body(tx_hex).send().await }
        });
        node.wait_started(1).await;

        let txid = "00".repeat(32);
        let url = format!("http://{server_addr}/tx/{txid}/raw");
        let response = tokio::time::timeout(Duration::from_secs(5), http.get(&url).send())
            .await
            .expect("the request is still waiting for a permit")
            .unwrap();
        assert_eq!(response.status(), 503);
        assert_eq!(response.headers()["retry-after"], "1");
        assert_eq!(node.started(), 1);

        node.hold.as_ref().unwrap().add_permits(1);
        assert_eq!(holder.await.unwrap().unwrap().status(), 200);
    }

    /// A hit is cached downstream only until the fee estimates are refreshed.
    #[tokio::test]
    async fn fee_estimates_max_age_until_refresh() {
        let batch = r#"[{"id":2,"result":{"feerate":0.00001,"blocks":2},"error":null}]"#;
        let node = spawn_fake_node(batch.to_string(), false).await;
        let (server_addr, state) = spawn_route_server(&node, 8, Duration::from_secs(30)).await;
        let url = format!("http://{server_addr}/fee-estimates");
        let http = reqwest::Client::new();

        let response = http.get(&url).send().await.unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(response.headers()["cache-control"], "public, max-age=30");
        assert_eq!(node.started(), 1);

        state.cached_fee_estimates.write().await.1 =
            Instant::now().checked_sub(Duration::from_secs(20));
        let response = http.get(&url).send().await.unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(response.headers()["cache-control"], "public, max-age=10");
        assert_eq!(node.started(), 1);
    }

    pub(crate) fn route_test_state() -> State {
        route_test_state_with_max_scripts(100)
    }

    fn route_test_state_with_max_scripts(max_scripts_per_subscription: usize) -> State {
        route_test_state_with_subscription_limits(100, max_scripts_per_subscription)
    }

    fn route_test_state_with_subscription_limits(
        max_active_subscriptions: usize,
        max_scripts_per_subscription: usize,
    ) -> State {
        route_test_state_with_limits(max_active_subscriptions, max_scripts_per_subscription, 100)
    }

    fn route_test_state_with_limits(
        max_active_subscriptions: usize,
        max_scripts_per_subscription: usize,
        max_txs_seen: usize,
    ) -> State {
        State::new(
            crate::store::AnyStore::Mem(crate::store::memory::MemoryStore::new()),
            Identity::generate(),
            bitcoin::PrivateKey::generate(bitcoin::NetworkKind::Test),
            crate::server::StateConfig {
                max_addresses: 100,
                max_txs_seen,
                descriptor_limits: Default::default(),
                max_derivations_per_request: 1_000,
                cache_control_seconds: 5,
                server_timing: false,
                derivation_cache_capacity: 1000,
                block_txids_cache_capacity: 100,
                reorg_data_keep_heights: 6,
                subscription_limits: crate::server::SubscriptionLimits {
                    max_active_subscriptions,
                    max_scripts_per_subscription,
                },
            },
        )
        .unwrap()
    }
}
