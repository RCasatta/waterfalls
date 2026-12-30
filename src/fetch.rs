use std::{
    collections::{HashMap, HashSet},
    path::PathBuf,
    str::FromStr,
    sync::{PoisonError, RwLock},
    time::Duration,
};

use anyhow::{anyhow, Context, Result};
use elements::{encode::Decodable, BlockHash};
use hyper::{body::Bytes, StatusCode};
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::json;
use tokio::time::sleep;

use crate::{
    be::{self, Family},
    server::{Arguments, Network},
    store::BlockMeta,
};

/// Confirmation targets the same as Esplora exposes via /fee-estimates. It is used to batch query
/// node using `estimatesmartfee`.
const CONF_TARGETS: [u16; 28] = [
    1u16, 2u16, 3u16, 4u16, 5u16, 6u16, 7u16, 8u16, 9u16, 10u16, 11u16, 12u16, 13u16, 14u16, 15u16,
    16u16, 17u16, 18u16, 19u16, 20u16, 21u16, 22u16, 23u16, 24u16, 25u16, 144u16, 504u16, 1008u16,
];

#[derive(Debug)]
pub enum Error {
    TxNotFound(String, crate::be::Txid),
    BlockNotFound(String, BlockHash),
    BlockHeaderNotFound(String, BlockHash),
    UnexpectedStatus(String, StatusCode),
    BackendUnavailable(String),
}

impl std::error::Error for Error {}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::TxNotFound(url, txid) => write!(f, "tx not found: {txid} for url {url}"),
            Error::BlockNotFound(url, hash) => write!(f, "block not found: {hash} for url {url}"),
            Error::BlockHeaderNotFound(url, hash) => {
                write!(f, "block header not found: {hash} for url {url}")
            }
            Error::UnexpectedStatus(url, status) => {
                write!(f, "unexpected status: {status} for url {url}")
            }
            Error::BackendUnavailable(message) => f.write_str(message),
        }
    }
}

pub struct Client {
    client: reqwest::Client,
    base_url: String,
    rpc_user_password: RwLock<Option<String>>,
    /// Where the credentials come from, to read them again if the node refuses them
    rpc_user_password_file: Option<PathBuf>,
}

const LOCAL: &str = "http://127.0.0.1";

impl Client {
    pub fn new(args: &Arguments) -> Result<Client> {
        args.is_valid()?;
        let rpc_user_password = if let Some(path) = args.rpc_user_password_file.as_ref() {
            if args.rpc_user_password.is_some() {
                log::warn!(
                    "--rpc-user-password is deprecated and ignored because --rpc-user-password-file is set"
                );
            }
            let content = std::fs::read_to_string(path).with_context(|| {
                format!("Failed to read rpc user password file {}", path.display())
            })?;
            Some(content.trim().to_string())
        } else if let Some(rpc_user_password) = args.rpc_user_password.as_ref() {
            log::warn!("--rpc-user-password is deprecated; use --rpc-user-password-file instead");
            Some(rpc_user_password.trim().to_string())
        } else {
            None
        };
        let port = args.network.default_node_listen_port();
        let base_url = args.node_url.clone().unwrap_or(format!("{LOCAL}:{port}"));
        log::info!("connecting to {base_url}");
        let mut builder = reqwest::Client::builder()
            .timeout(Duration::from_secs(args.request_timeout_seconds))
            .connect_timeout(Duration::from_secs(args.request_timeout_seconds)); // Connection establishment timeout
        if args.node_disable_conn_pool {
            // No keep-alive reuse: each request opens a fresh connection.
            builder = builder.pool_max_idle_per_host(0);
        }
        let client = builder
            .build()
            .with_context(|| "Failed to create HTTP client with timeout")?;

        Ok(Client {
            client,
            base_url,
            rpc_user_password: RwLock::new(rpc_user_password),
            rpc_user_password_file: args.rpc_user_password_file.clone(),
        })
    }

    pub async fn authenticated_rpc_preflight(&self) -> Result<()> {
        log::info!("checking rpc authentication against {}", self.base_url);
        self.preflight_call("getnetworkinfo", "RPC authentication preflight")
            .await?;
        Ok(())
    }

    /// Fails if the node has no txindex: without it the node finds only the transactions in the
    /// mempool, so clients couldn't download the transactions of their history.
    ///
    /// An index still being built is accepted, since it's going to be complete.
    async fn validate_txindex(&self) -> Result<()> {
        let indexes = self.preflight_call("getindexinfo", "txindex check").await?;
        let Some(txindex) = indexes.get("txindex") else {
            anyhow::bail!("the node has no transaction index, restart it with txindex=1");
        };
        if txindex["synced"].as_bool() != Some(true) {
            log::warn!(
                "the txindex of the node is not synced yet, confirmed transactions may be \
                 reported as not found until it is: {txindex}"
            );
        }
        Ok(())
    }

    /// Calls the RPC `method` without params and returns its result, `check` names the call in the
    /// errors. A node not ready to answer is reported as [`Error::BackendUnavailable`].
    async fn preflight_call(&self, method: &str, check: &str) -> Result<serde_json::Value> {
        let data = json!({
            "jsonrpc": "1.0",
            "id": "waterfalls-rpc-preflight",
            "method": method,
            "params": [],
        });
        let data = serde_json::to_string(&data)?;
        let response = self
            .rpc(data)
            .await
            .with_context(|| format!("{check} failed for {}", self.base_url))?;
        let status = response.status();
        let text = response.text().await?;
        if status != 200 {
            let message = format!("{check} failed with status:{status}, body is {text}");
            if retryable_status(status) {
                return Err(Error::BackendUnavailable(message).into());
            }
            anyhow::bail!(message);
        }

        let mut value: serde_json::Value = serde_json::from_str(&text)
            .with_context(|| format!("{check} returned invalid JSON: {text}"))?;
        if !value["error"].is_null() {
            if value["error"]["code"].as_i64() == Some(RPC_IN_WARMUP) {
                return Err(Error::BackendUnavailable(format!(
                    "{check} failed: {}",
                    value["error"]
                ))
                .into());
            }
            anyhow::bail!("{check} failed: {}", value["error"]);
        }
        match value.get_mut("result") {
            Some(result) => Ok(result.take()),
            None => anyhow::bail!("{check} returned JSON without result"),
        }
    }

    pub(crate) async fn validate_backend(
        &self,
        network: Network,
    ) -> std::result::Result<(), BackendValidationError> {
        self.authenticated_rpc_preflight()
            .await
            .map_err(BackendValidationError::classify)?;
        self.validate_network(network)
            .await
            .map_err(BackendValidationError::classify)?;
        self.validate_txindex()
            .await
            .map_err(BackendValidationError::classify)
    }

    pub async fn validate_network(&self, network: Network) -> Result<()> {
        let chain_info = self.chain_info().await?;
        validate_node_chain(network, &chain_info.chain)
    }

    /// Sends a request to the RPC interface of the node.
    ///
    /// The node writes a new cookie file every time it starts: if it refuses the credentials, they
    /// are read again from the file, and the request is sent again if they changed.
    async fn rpc(&self, data: String) -> reqwest::Result<reqwest::Response> {
        let data = Bytes::from(data);
        let user_password = self
            .rpc_user_password
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .expect("validated by Arguments");
        let send = |user_password: &str| {
            // not in the url, where some characters of the password would have a meaning
            let (user, password) = user_password.split_once(':').unwrap_or((user_password, ""));
            self.client
                .post(&self.base_url)
                .basic_auth(user, Some(password))
                .body(data.clone())
                .send()
        };
        let response = send(&user_password).await?;
        if response.status() == StatusCode::UNAUTHORIZED {
            if let Some(new) = self.reload_rpc_user_password(&user_password) {
                return send(&new).await;
            }
        }
        Ok(response)
    }

    /// The credentials in the file, if they are not the `refused` ones
    fn reload_rpc_user_password(&self, refused: &str) -> Option<String> {
        let path = self.rpc_user_password_file.as_ref()?;
        let content = std::fs::read_to_string(path)
            .inspect_err(|e| log::warn!("cannot read again {}: {e}", path.display()))
            .ok()?;
        let new = content.trim();
        if new.is_empty() || new == refused {
            return None;
        }
        log::info!("the rpc credentials in {} changed", path.display());
        *self
            .rpc_user_password
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Some(new.to_string());
        Some(new.to_string())
    }

    // `curl http://127.0.0.1:7041/rest/blockhashbyheight/0.hex`
    pub async fn block_hash(&self, height: u32) -> Result<Option<BlockHash>> {
        let base = &self.base_url;
        let url = format!("{base}/rest/blockhashbyheight/{height}.hex",);
        let response = self
            .client
            .get(&url)
            .send()
            .await
            .with_context(|| format!("failing for {url}"))?;
        let status = response.status();
        if status == 200 {
            let hex = response
                .text()
                .await
                .with_context(|| format!("failing converting body to text for {url}"))?;
            let hex = hex.trim();
            Ok(Some(BlockHash::from_str(hex).with_context(|| {
                format!("failing converting {hex} to BlockHash")
            })?))
        } else if response.status() == 404 || response.status() == 503 {
            Ok(None)
        } else {
            error_panic!("{url} return unexpected status {status} for block_hash");
        }
    }

    /// GET /rest/chaininfo.json
    pub async fn chain_info(&self) -> Result<ChainInfo> {
        let base = &self.base_url;
        let url = format!("{base}/rest/chaininfo.json");

        let response = self
            .client
            .get(&url)
            .send()
            .await
            .with_context(|| format!("failing for {url}"))?;

        let status = response.status();
        if status == 200 {
            let text = response
                .text()
                .await
                .with_context(|| format!("failing converting body to text for {url}"))?;
            let chain_info: ChainInfo = serde_json::from_str(&text)
                .with_context(|| format!("failing converting {text} to ChainInfo"))?;
            Ok(chain_info)
        } else {
            Err(Error::UnexpectedStatus(url, status).into())
        }
    }

    /// GET /rest/block/<BLOCK-HASH>.<bin|hex|json>
    pub async fn block(&self, hash: BlockHash, family: Family) -> Result<be::Block> {
        let base = &self.base_url;
        let url = format!("{base}/rest/block/{hash}.bin",);
        let resp = self
            .client
            .get(&url)
            .send()
            .await
            .with_context(|| format!("failing for {url}"))?;
        let status = resp.status();
        if status == 404 {
            return Err(Error::BlockNotFound(url, hash).into());
        } else if status != 200 {
            return Err(Error::UnexpectedStatus(url, status).into());
        }

        let bytes = resp.bytes().await?;

        match family {
            Family::Bitcoin => {
                let block = <bitcoin::Block as bitcoin::consensus::Decodable>::consensus_decode(
                    &mut bytes.as_ref(),
                )?;
                Ok(be::Block::Bitcoin(Box::new(block)))
            }
            Family::Elements => {
                let block = elements::Block::consensus_decode(bytes.as_ref())?;
                Ok(be::Block::Elements(Box::new(block)))
            }
        }
    }

    pub async fn block_header_json(
        &self,
        hash: BlockHash,
        family: Family,
    ) -> Result<Option<HeaderJson>> {
        let base = &self.base_url;
        let url = match family {
            // see https://github.com/bitcoin/bitcoin/blob/master/doc/REST-interface.md#blockheaders
            Family::Bitcoin => format!("{base}/rest/headers/{hash}.json",),
            Family::Elements => format!("{base}/rest/headers/1/{hash}.json",), // pre bitcoin 24.0
        };

        loop {
            let mut builder = self.client.get(&url);
            if family == Family::Bitcoin {
                builder = builder.query(&[("count", "1")]);
            }
            let resp = builder
                .send()
                .await
                .with_context(|| format!("failing for {url}"))?;
            let status = resp.status();
            if status == 404 {
                log::debug!("block header json {hash} returned 404, not in the best chain");
                return Ok(None);
            } else if status == 503 {
                log::warn!(
                    "block header {hash} returned 503 service unavailable, retrying in one second"
                );
                sleep(Duration::from_secs(1)).await;
                continue;
            } else if status != 200 {
                return Err(Error::UnexpectedStatus(url, status).into());
            }

            let text = resp.text().await?;
            let mut header: Vec<HeaderJson> = serde_json::from_str(&text)
                .with_context(|| format!("failing converting {text} to Vec<HeaderJson>"))?;
            let header = match header.pop() {
                Some(header) => header,
                None => {
                    log::debug!("block header {hash} returned no header, not in the best chain");
                    return Ok(None);
                }
            };
            return Ok(Some(header));
        }
    }

    /// GET /rest/headers/<BLOCK-HASH>.<bin|hex|json>
    pub async fn block_header(&self, hash: BlockHash, family: Family) -> Result<be::BlockHeader> {
        let base = &self.base_url;
        let url = match family {
            // see https://github.com/bitcoin/bitcoin/blob/master/doc/REST-interface.md#blockheaders
            Family::Bitcoin => format!("{base}/rest/headers/{hash}.bin",),
            Family::Elements => format!("{base}/rest/headers/1/{hash}.bin",), // pre bitcoin 24.0
        };

        loop {
            let mut builder = self.client.get(&url);
            if family == Family::Bitcoin {
                builder = builder.query(&[("count", "1")]);
            }
            let resp = builder
                .send()
                .await
                .with_context(|| format!("failing for {url}"))?;
            let status = resp.status();
            if status == 404 {
                log::warn!("block header {hash} returned 404, reorg happened");
                return Err(Error::BlockHeaderNotFound(url, hash).into());
            } else if status == 503 {
                log::warn!(
                    "block header {hash} returned 503 service unavailable, retrying in one second"
                );
                sleep(Duration::from_secs(1)).await;
                continue;
            } else if status != 200 {
                return Err(Error::UnexpectedStatus(url, status).into());
            }

            let bytes = resp.bytes().await?;
            if bytes.is_empty() {
                // the node answers 200 with no headers for an unknown hash
                return Err(Error::BlockHeaderNotFound(url, hash).into());
            }
            return match family {
                Family::Bitcoin => {
                    let header =
                        <bitcoin::block::Header as bitcoin::consensus::Decodable>::consensus_decode(
                            &mut &bytes[..],
                        )?;
                    Ok(be::BlockHeader::Bitcoin(Box::new(header)))
                }
                Family::Elements => {
                    let header = elements::BlockHeader::consensus_decode(&bytes[..])?;
                    Ok(be::BlockHeader::Elements(Box::new(header)))
                }
            };
        }
    }

    // curl http://127.0.0.1:7041/rest/
    // curl -s http://localhost:7041/rest/mempool/contents.json | jq
    // verbose false is not supported on liquid
    pub async fn mempool(&self, support_verbose: bool) -> Result<HashSet<crate::be::Txid>> {
        let base = &self.base_url;
        let url = format!("{base}/rest/mempool/contents.json");

        let query = if support_verbose {
            HashMap::from([("verbose".to_string(), "false".to_string())])
        } else {
            HashMap::new()
        };

        let resp = self
            .client
            .get(&url)
            .query(&query)
            .send()
            .await
            .with_context(|| {
                format!("failure opening {url}, is it correct and rest flag enabled in the node?")
            })?;
        let status = resp.status();
        if status != 200 {
            return Err(Error::UnexpectedStatus(url, status).into());
        }
        let body_bytes = resp
            .bytes()
            .await
            .with_context(|| format!("failure reading {url} body in bytes"))?;

        Ok(if support_verbose {
            serde_json::from_slice(&body_bytes)
                .with_context(|| format!("failure converting {url} body in HashSet<Txid> "))?
        } else {
            let content: HashMap<crate::be::Txid, Empty> = serde_json::from_slice(&body_bytes)
                .with_context(|| {
                    format!("failure converting {url} body in HashMap<Txid, Empty> ")
                })?;

            content.into_keys().collect()
        })
    }

    /// GET /rest/tx/<TX-HASH>.<bin|hex|json>
    pub async fn tx(&self, txid: crate::be::Txid, family: Family) -> Result<be::Transaction> {
        let base = &self.base_url;
        let url = format!("{base}/rest/tx/{txid}.bin");

        loop {
            let resp = self.client.get(&url).send().await?;

            let status = resp.status();
            if status == 404 {
                return Err(Error::TxNotFound(url, txid).into());
            } else if status == 503 {
                log::error!("tx {txid} returned 503 service unavailable, retrying in one second");
                sleep(Duration::from_secs(1)).await;
                continue;
            } else if status != 200 {
                return Err(Error::UnexpectedStatus(url, status).into());
            }

            let bytes = resp.bytes().await?;

            return be::Transaction::from_bytes(bytes.as_ref(), family);
        }
    }

    /// The transaction and its block, in a single request.
    ///
    /// It goes through the RPC interface: via REST the binary format doesn't have the block, and
    /// the JSON one has only its hash.
    pub async fn tx_with_block(
        &self,
        txid: crate::be::Txid,
        family: Family,
    ) -> Result<TxWithBlock> {
        let node = format!("getrawtransaction at {}", self.base_url);
        let data = json!({
            "jsonrpc": "1.0",
            "id": "waterfalls-tx",
            "method": "getrawtransaction",
            "params": [txid, true],
        });
        let data = serde_json::to_string(&data)?;

        loop {
            let resp = self.rpc(data.clone()).await?;
            let status = resp.status();
            if status == 503 {
                log::warn!("{node} returned 503 service unavailable, retrying in one second");
                sleep(Duration::from_secs(1)).await;
                continue;
            }
            let bytes = resp.bytes().await?;
            // an RPC error has a status other than 200, with the details in the body
            let reply: RawTxReply = match serde_json::from_slice(&bytes) {
                Ok(reply) => reply,
                Err(_) if status != 200 => return Err(Error::UnexpectedStatus(node, status).into()),
                Err(e) => {
                    return Err(e)
                        .with_context(|| format!("failing converting the reply of {node}"))
                }
            };
            return match (reply.result, reply.error) {
                (_, Some(e)) if e.code == RPC_IN_WARMUP => {
                    log::warn!("{node} failed, the node is starting, retrying in one second");
                    sleep(Duration::from_secs(1)).await;
                    continue;
                }
                // The RPC refuses to return this transaction, REST does it if it's indexed
                (_, Some(e))
                    if e.code == RPC_INVALID_ADDRESS_OR_KEY
                        && e.message.contains("genesis block coinbase") =>
                {
                    let tx = self.tx(txid, family).await?;
                    Ok(TxWithBlock { tx, block: None })
                }
                (_, Some(e)) if e.code == RPC_INVALID_ADDRESS_OR_KEY => {
                    Err(Error::TxNotFound(node, txid).into())
                }
                (_, Some(e)) => Err(anyhow!("{node} failed: {} {}", e.code, e.message)),
                (Some(result), None) => Ok(TxWithBlock {
                    tx: be::Transaction::from_str(&result.hex, family)?,
                    block: result.block(),
                }),
                (None, None) => Err(anyhow!("{node} returned no result, status {status}")),
            };
        }
    }

    /// GET /rest/tx/<TX-HASH>.json
    ///
    /// Returns the hash of the block including the transaction, `None` if it's in the mempool.
    /// The block may be stale: the node keeps returning its coinbase after a reorg.
    pub async fn tx_block_hash(&self, txid: crate::be::Txid) -> Result<Option<BlockHash>> {
        let url = format!("{}/rest/tx/{txid}.json", self.base_url);
        let not_found = Error::TxNotFound(url.clone(), txid);
        let tx: TxBlockHashJson = self.get_json(url, not_found).await?;
        Ok(tx.blockhash)
    }

    /// GET /rest/block/notxdetails/<BLOCK-HASH>.json
    pub async fn block_txids(&self, hash: BlockHash) -> Result<BlockTxids> {
        let url = format!("{}/rest/block/notxdetails/{hash}.json", self.base_url);
        let not_found = Error::BlockNotFound(url.clone(), hash);
        self.get_json(url, not_found).await
    }

    /// Fails with `not_found` if the node answers 404, and retries for as long as it answers 503
    async fn get_json<T: DeserializeOwned>(&self, url: String, not_found: Error) -> Result<T> {
        loop {
            let resp = self.client.get(&url).send().await?;

            let status = resp.status();
            if status == 404 {
                return Err(not_found.into());
            } else if status == 503 {
                log::warn!("{url} returned 503 service unavailable, retrying in one second");
                sleep(Duration::from_secs(1)).await;
                continue;
            } else if status != 200 {
                return Err(Error::UnexpectedStatus(url, status).into());
            }

            let bytes = resp.bytes().await?;
            return serde_json::from_slice(&bytes)
                .with_context(|| format!("failing converting the response of {url}"));
        }
    }

    /// POST /tx
    ///
    /// It must go through RPC interface because the node doesn't support broadcasting via REST
    /// We can't go full RPC for other methods because RPC doesn't return binary data
    ///
    pub async fn broadcast(&self, tx: &be::Transaction) -> Result<crate::be::Txid> {
        let tx_hex = tx.serialize_hex();

        log::info!("broadcasting to url {}", self.base_url);

        let data = json!({
            "jsonrpc":"1.0",
            "id": tx.txid(),
            "method": "sendrawtransaction",
            "params": [tx_hex],
        });
        log::trace!("data {data:?}");
        let data = serde_json::to_string(&data)?;

        let response = self.rpc(data).await?;
        let status = response.status();
        let text = response.text().await?;
        if status != 200 {
            anyhow::bail!("broadcast failed with status:{status}, body is {text}");
        }
        let txid = parse_broadcast_response(&text)?;
        assert_eq!(txid, tx.txid());
        Ok(txid)
    }

    pub(crate) async fn get_next(
        &self,
        last: &crate::store::BlockMeta,
        family: Family,
    ) -> Result<ChainStatus> {
        if let Some(header) = self.block_header_json(last.hash, family).await? {
            if let Some(next) = header.nextblockhash {
                let header = self.block_header(next, family).await?;
                Ok(ChainStatus::NewBlock(BlockMeta::new(
                    last.height + 1,
                    next,
                    header.time(),
                )))
            } else {
                Ok(ChainStatus::Tip)
            }
        } else {
            Ok(ChainStatus::Reorg)
        }
    }

    /// Estimating requires RPC (estimatesmartfee) to avoid multiple requests for
    /// different targets with a single batch RPC request.
    pub async fn fee_estimates(&self) -> Result<HashMap<u16, f64>> {
        log::info!("fetching fee estimates from {}", self.base_url);

        let batch: Vec<serde_json::Value> = CONF_TARGETS
            .iter()
            .map(|t| {
                json!({
                    "jsonrpc": "1.0",
                    "id": t,
                    "method": "estimatesmartfee",
                    "params": [t, "ECONOMICAL"],
                })
            })
            .collect();
        let data = serde_json::to_string(&batch)?;

        let response = self.rpc(data).await?;
        let status = response.status();
        let text = response.text().await?;
        if status != 200 {
            let msg = format!("fee estimate fetch failed with status:{status}, body is {text}");
            log::warn!("{msg}");
            anyhow::bail!("{msg}");
        }

        parse_fee_estimates_rpc_reply(&text)
    }
}

fn parse_fee_estimates_rpc_reply(text: &str) -> anyhow::Result<HashMap<u16, f64>> {
    let replies: Vec<serde_json::Value> = serde_json::from_str(text)?;
    Ok(replies
        .iter()
        .filter_map(|reply| {
            // in our request we are setting the id as the requested block target
            let target = reply["id"].as_u64().and_then(|id| u16::try_from(id).ok())?;
            if !reply["error"].is_null() {
                log::warn!(
                    "failed estimating fee for target {}: {:?}",
                    target,
                    reply["error"]
                );
                return None;
            }
            let result = &reply["result"];
            if !result["errors"].is_null() {
                log::warn!(
                    "failed estimating fee for target {}: {:?}",
                    target,
                    result["errors"]
                );
                return None;
            }
            let feerate = result["feerate"].as_f64()?;
            if feerate == -1f64 {
                log::warn!("not enough data to estimate fee for target {target}");
                return None;
            }
            // Convert from BTC/kB to sat/vB
            Some((target, feerate * 100_000f64))
        })
        .collect())
}

fn parse_broadcast_response(text: &str) -> anyhow::Result<crate::be::Txid> {
    let value: serde_json::Value = serde_json::from_str(text)?;
    let txid_text = value
        .get("result")
        .ok_or(anyhow!("unexpected json without result"))?
        .as_str()
        .ok_or(anyhow!("unexpected non-string result"))?;
    crate::be::Txid::from_str(txid_text)
}

#[derive(Debug)]
pub enum ChainStatus {
    Tip,
    NewBlock(BlockMeta),
    Reorg,
}

#[derive(Deserialize)]
pub struct Empty {}

#[derive(Deserialize, Debug, Clone)]
pub struct HeaderJson {
    pub hash: BlockHash,
    pub height: u32,
    pub time: u32,
    pub nextblockhash: Option<BlockHash>,
}

#[derive(Deserialize, Debug, Clone)]
pub struct ChainInfo {
    pub chain: String,
    pub blocks: u32,
    pub headers: u32,
    pub bestblockhash: BlockHash,
}

fn validate_node_chain(network: Network, actual: &str) -> Result<()> {
    let expected = network.node_chain_name();
    if actual != expected {
        anyhow::bail!(
            "configured network {network} expects node chain {expected}, but backend reports {actual}"
        );
    }
    Ok(())
}

#[derive(Debug)]
pub(crate) struct BackendValidationError {
    error: anyhow::Error,
    retryable: bool,
}

impl BackendValidationError {
    pub(crate) fn is_retryable(&self) -> bool {
        self.retryable
    }

    pub(crate) fn unavailable(error: anyhow::Error) -> Self {
        Self {
            error,
            retryable: true,
        }
    }

    pub(crate) fn invalid(error: anyhow::Error) -> Self {
        Self {
            error,
            retryable: false,
        }
    }

    fn classify(error: anyhow::Error) -> Self {
        let retryable_request = error
            .downcast_ref::<reqwest::Error>()
            .is_some_and(|error| !error.is_builder() && !error.is_redirect());
        let retryable_fetch = error
            .downcast_ref::<Error>()
            .is_some_and(|error| match error {
                Error::UnexpectedStatus(_, status) => retryable_status(*status),
                Error::BackendUnavailable(_) => true,
                _ => false,
            });
        if retryable_request || retryable_fetch {
            Self::unavailable(error)
        } else {
            Self::invalid(error)
        }
    }
}

impl std::fmt::Display for BackendValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if f.alternate() {
            write!(f, "{:#}", self.error)
        } else {
            self.error.fmt(f)
        }
    }
}

impl std::error::Error for BackendValidationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.error.as_ref())
    }
}

fn retryable_status(status: StatusCode) -> bool {
    status.is_server_error()
        || status == StatusCode::REQUEST_TIMEOUT
        || status == StatusCode::TOO_MANY_REQUESTS
}

#[derive(Deserialize)]
struct TxBlockHashJson {
    blockhash: Option<BlockHash>,
}

/// Error codes of the node RPC
const RPC_INVALID_ADDRESS_OR_KEY: i64 = -5;
const RPC_IN_WARMUP: i64 = -28;

#[derive(Deserialize)]
struct RawTxReply {
    result: Option<RawTxJson>,
    error: Option<RpcErrorJson>,
}

#[derive(Deserialize)]
struct RawTxJson {
    hex: String,
    blockhash: Option<BlockHash>,
    confirmations: Option<u32>,
    /// Missing if the block is stale
    blocktime: Option<u32>,
}

impl RawTxJson {
    fn block(&self) -> Option<TxBlock> {
        Some(TxBlock {
            hash: self.blockhash?,
            confirmations: self.confirmations?,
            time: self.blocktime?,
        })
    }
}

#[derive(Deserialize)]
struct RpcErrorJson {
    code: i64,
    message: String,
}

/// A transaction and its block, `None` if it's in the mempool or only in a stale block
pub struct TxWithBlock {
    pub tx: be::Transaction,
    pub block: Option<TxBlock>,
}

/// The block of a transaction, with the confirmations seen by the node
pub struct TxBlock {
    pub hash: BlockHash,
    pub confirmations: u32,
    pub time: u32,
}

/// The height of a block and its txids, in the order of the block
#[derive(Deserialize, Debug)]
pub struct BlockTxids {
    pub height: u32,
    pub tx: Vec<crate::be::Txid>,
}

#[cfg(test)]
mod test {
    use std::io::Write;

    #[cfg(feature = "synced_node")]
    use elements::BlockHash;
    #[cfg(feature = "synced_node")]
    use std::str::FromStr;

    use crate::server::{Arguments, Network};
    #[cfg(feature = "synced_node")]
    use crate::Family;

    use super::{
        parse_fee_estimates_rpc_reply, validate_node_chain, BackendValidationError, Client,
    };

    #[test]
    fn configured_network_accepts_matching_node_chain() {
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
            validate_node_chain(network, network.node_chain_name()).unwrap();
        }
    }

    #[test]
    fn configured_network_rejects_wrong_node_chain() {
        let err = validate_node_chain(Network::BitcoinTestnet, "testnet4").unwrap_err();
        assert!(err.to_string().contains("expects node chain test"));
        assert!(err.to_string().contains("backend reports testnet4"));
        assert!(!BackendValidationError::classify(err).is_retryable());
    }

    #[test]
    fn test_parse_fee_estimates_rpc_reply() {
        let json = r#"[
            {"id": 1, "error": null, "result": {"feerate": 0.00010000}},
            {"id": 2, "error": null, "result": {"feerate": 0.00005000}},
            {"id": 3, "error": null, "result": {"feerate": -1}},
            {"id": 4, "error": "some rpc error", "result": null},
            {"id": 5, "error": null, "result": {"errors": ["Insufficient data"]}},
            {"id": 6, "error": null, "result": {"feerate": 0.00002000}},
            {"id": 7, "error": null, "result": {}},
            {"id": 8, "error": null, "result": {"feerate": "not-a-number"}}
        ]"#;

        let result = parse_fee_estimates_rpc_reply(json).unwrap();

        // target 1: 0.00010000 BTC/kB == 10.0 sat/vB
        assert_eq!(result[&1], 10.0);
        // target 2: 0.00005000 BTC/kB == 5.0 sat/vB
        assert_eq!(result[&2], 5.0);
        // target 3: feerate == -1 -> filtered out
        assert!(!result.contains_key(&3));
        // target 4: has rpc error -> filtered out
        assert!(!result.contains_key(&4));
        // target 5: has result.errors -> filtered out
        assert!(!result.contains_key(&5));
        // target 6: 0.00002000 BTC/kB == 2.0 sat/vB
        assert_eq!(result[&6], 2.0);
        // target 7: feerate field missing -> filtered out
        assert!(!result.contains_key(&7));
        // target 8: feerate is not a number -> filtered out
        assert!(!result.contains_key(&8));
    }

    #[test]
    fn test_parse_fee_estimates_rpc_reply_invalid_input() {
        assert!(parse_fee_estimates_rpc_reply("not json").is_err());
        assert!(parse_fee_estimates_rpc_reply("{}").is_err());
        assert!(parse_fee_estimates_rpc_reply("").is_err());
        assert!(parse_fee_estimates_rpc_reply("42").is_err());
    }

    #[test]
    fn test_parse_fee_estimates_rpc_reply_out_of_order_batch() {
        let json = r#"[
            {"id": 6, "error": null, "result": {"feerate": 0.00002000}},
            {"id": 1, "error": null, "result": {"feerate": 0.00010000}},
            {"id": 2, "error": null, "result": {"feerate": 0.00005000}}
        ]"#;

        let result = parse_fee_estimates_rpc_reply(json).unwrap();

        assert_eq!(result[&1], 10.0);
        assert_eq!(result[&2], 5.0);
        assert_eq!(result[&6], 2.0);
    }

    /// Spawn a minimal HTTP/1.1 server on loopback that counts the TCP
    /// connections it accepts and answers every request with the same canned
    /// blockhash, keeping the connection alive for any follow-up requests.
    /// Returns the bound address and the accept counter.
    async fn spawn_counting_node() -> (
        std::net::SocketAddr,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connections = Arc::new(AtomicUsize::new(0));
        let counter = connections.clone();

        tokio::spawn(async move {
            // A valid 64-hex blockhash so `block_hash` parses the body successfully.
            const HASH_HEX: &str =
                "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f";
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{HASH_HEX}",
                HASH_HEX.len()
            );
            loop {
                let (mut socket, _) = match listener.accept().await {
                    Ok(pair) => pair,
                    Err(_) => break,
                };
                counter.fetch_add(1, Ordering::SeqCst);
                let response = response.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    // Serve each request on this connection until the client closes it,
                    // so a reused keep-alive connection is counted only once.
                    'conn: loop {
                        let mut req = Vec::new();
                        loop {
                            match socket.read(&mut buf).await {
                                Ok(0) | Err(_) => break 'conn, // client closed the connection
                                Ok(n) => {
                                    req.extend_from_slice(&buf[..n]);
                                    if req.windows(4).any(|w| w == b"\r\n\r\n") {
                                        break; // full request headers received
                                    }
                                }
                            }
                        }
                        if socket.write_all(response.as_bytes()).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        (addr, connections)
    }

    async fn spawn_rpc_preflight_node(
        status: &str,
        body: &str,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        spawn_node_responses(&[(status, body)]).await
    }

    async fn spawn_node_responses(
        responses: &[(&str, &str)],
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let responses: Vec<_> = responses
            .iter()
            .map(|(status, body)| (status.to_string(), body.to_string()))
            .collect();

        let handle = tokio::spawn(async move {
            for (status, body) in responses {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 1024];
                loop {
                    let n = socket.read(&mut buf).await.unwrap();
                    if n == 0 || buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }

                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                socket.write_all(response.as_bytes()).await.unwrap();
            }
        });

        (addr, handle)
    }

    fn node_client(addr: std::net::SocketAddr, disable_conn_pool: bool) -> Client {
        node_client_url(format!("http://{addr}"), disable_conn_pool)
    }

    fn node_client_url(node_url: String, disable_conn_pool: bool) -> Client {
        let mut rpc_user_password_file = tempfile::NamedTempFile::new().unwrap();
        write!(rpc_user_password_file, "user:pass").unwrap();
        let args = Arguments {
            network: Network::Bitcoin,
            node_url: Some(node_url),
            rpc_user_password_file: Some(rpc_user_password_file.path().to_path_buf()),
            request_timeout_seconds: 30, // Default::default() leaves this 0, which is_valid() rejects
            node_disable_conn_pool: disable_conn_pool,
            ..Arguments::default()
        };
        Client::new(&args).unwrap()
    }

    #[tokio::test]
    async fn test_authenticated_rpc_preflight_succeeds() {
        let (addr, handle) =
            spawn_rpc_preflight_node("200 OK", r#"{"result":{"version":280000},"error":null}"#)
                .await;
        let client = node_client(addr, false);

        client.authenticated_rpc_preflight().await.unwrap();
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn test_authenticated_rpc_preflight_fails_on_unauthorized() {
        let (addr, handle) = spawn_rpc_preflight_node("401 Unauthorized", "").await;
        let client = node_client(addr, false);

        let err = client.authenticated_rpc_preflight().await.unwrap_err();
        assert!(err.to_string().contains("status:401 Unauthorized"));
        handle.await.unwrap();
    }

    /// The node writes a new cookie when it restarts
    #[tokio::test]
    async fn rpc_credentials_are_read_again_when_refused() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        // `user:n/w@:%41`, the only credentials accepted, with characters special in a url
        let accepted = "authorization: Basic dXNlcjpuL3dAOiU0MQ==";
        let requests = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let served = requests.clone();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                served.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut request = Vec::new();
                while !request.ends_with(b"}") {
                    assert_ne!(socket.read_buf(&mut request).await.unwrap(), 0);
                }
                let request = String::from_utf8(request).unwrap();
                let (status, body) = if request.contains(accepted) {
                    ("200 OK", r#"{"result":{},"error":null}"#)
                } else {
                    ("401 Unauthorized", "")
                };
                let len = body.len();
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n{body}"
                );
                socket.write_all(response.as_bytes()).await.unwrap();
            }
        });
        let requests = || requests.load(std::sync::atomic::Ordering::SeqCst);

        let cookie = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(cookie.path(), "user:old").unwrap();
        let client = Client::new(&Arguments {
            network: Network::Bitcoin,
            node_url: Some(format!("http://{addr}")),
            rpc_user_password_file: Some(cookie.path().to_path_buf()),
            request_timeout_seconds: 30,
            ..Arguments::default()
        })
        .unwrap();

        // the same credentials are not tried again
        let err = client.authenticated_rpc_preflight().await.unwrap_err();
        assert!(err.to_string().contains("status:401 Unauthorized"));
        assert_eq!(requests(), 1);

        std::fs::write(cookie.path(), "user:n/w@:%41\n").unwrap();
        client.authenticated_rpc_preflight().await.unwrap();
        assert_eq!(requests(), 3);

        // the new ones are kept
        client.authenticated_rpc_preflight().await.unwrap();
        assert_eq!(requests(), 4);
    }

    #[tokio::test]
    async fn backend_validation_retries_connection_failures() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let client = node_client(addr, false);

        let err = client.validate_backend(Network::Bitcoin).await.unwrap_err();

        assert!(err.is_retryable());
        assert!(err
            .to_string()
            .contains("RPC authentication preflight failed"));
    }

    #[tokio::test]
    async fn backend_validation_rejects_invalid_node_url() {
        let client = node_client_url("http://not a url".to_string(), false);

        let err = client.validate_backend(Network::Bitcoin).await.unwrap_err();

        assert!(!err.is_retryable());
        assert!(err
            .to_string()
            .contains("RPC authentication preflight failed"));
    }

    #[tokio::test]
    async fn backend_validation_rejects_bad_credentials() {
        let (addr, handle) = spawn_rpc_preflight_node("401 Unauthorized", "").await;
        let client = node_client(addr, false);

        let err = client.validate_backend(Network::Bitcoin).await.unwrap_err();

        assert!(!err.is_retryable());
        assert!(err.to_string().contains("status:401 Unauthorized"));
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn backend_validation_retries_service_unavailable() {
        let (addr, handle) = spawn_rpc_preflight_node("503 Service Unavailable", "").await;
        let client = node_client(addr, false);

        let err = client.validate_backend(Network::Bitcoin).await.unwrap_err();

        assert!(err.is_retryable());
        assert!(err.to_string().contains("status:503 Service Unavailable"));
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn backend_validation_retries_node_warmup() {
        let (addr, handle) = spawn_rpc_preflight_node(
            "200 OK",
            r#"{"result":null,"error":{"code":-28,"message":"Loading block index"}}"#,
        )
        .await;
        let client = node_client(addr, false);

        let err = client.validate_backend(Network::Bitcoin).await.unwrap_err();

        assert!(err.is_retryable());
        assert!(err.to_string().contains("Loading block index"));
        handle.await.unwrap();
    }

    /// An error answer is not parsed as a mempool, even when its body is valid JSON.
    #[tokio::test]
    async fn mempool_fails_on_error_status() {
        let (addr, handle) = spawn_node_responses(&[
            ("503 Service Unavailable", "{}"),
            ("503 Service Unavailable", "[]"),
        ])
        .await;
        let client = node_client(addr, false);

        for support_verbose in [false, true] {
            let err = client.mempool(support_verbose).await.unwrap_err();
            assert!(err.to_string().contains("503 Service Unavailable"), "{err}");
        }
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn backend_validation_retries_chain_info_unavailable() {
        let (addr, handle) = spawn_node_responses(&[
            ("200 OK", r#"{"result":{"version":280000},"error":null}"#),
            ("503 Service Unavailable", ""),
        ])
        .await;
        let client = node_client(addr, false);

        let err = client.validate_backend(Network::Bitcoin).await.unwrap_err();

        assert!(err.is_retryable());
        assert!(err.to_string().contains("503 Service Unavailable"));
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn backend_validation_rejects_wrong_node_network() {
        let (addr, handle) = spawn_node_responses(&[
            (
                "200 OK",
                r#"{"result":{"version":280000},"error":null}"#,
            ),
            (
                "200 OK",
                r#"{"chain":"signet","blocks":1,"headers":1,"bestblockhash":"00000008819873e925422c1ff0f99f7c85b01e6bffe137e43aeb8f5358f2a4db"}"#,
            ),
        ])
        .await;
        let client = node_client(addr, false);

        let err = client.validate_backend(Network::Bitcoin).await.unwrap_err();

        assert!(!err.is_retryable());
        assert!(err.to_string().contains("expects node chain main"));
        assert!(err.to_string().contains("backend reports signet"));
        handle.await.unwrap();
    }

    /// Validates a backend on the right network, answering `getindexinfo` with `index_info`
    async fn validate_with_index_info(
        status: &str,
        index_info: &str,
    ) -> Result<(), BackendValidationError> {
        let (addr, handle) = spawn_node_responses(&[
            ("200 OK", r#"{"result":{"version":280000},"error":null}"#),
            (
                "200 OK",
                r#"{"chain":"main","blocks":1,"headers":1,"bestblockhash":"00000000839a8e6886ab5951d76f411475428afc90947ee320161bbf18eb6048"}"#,
            ),
            (status, index_info),
        ])
        .await;
        let result = node_client(addr, false)
            .validate_backend(Network::Bitcoin)
            .await;
        handle.await.unwrap();
        result
    }

    #[tokio::test]
    async fn backend_validation_accepts_txindex() {
        for synced in [true, false] {
            let info = format!(
                r#"{{"result":{{"txindex":{{"synced":{synced},"best_block_height":1}}}},"error":null}}"#
            );
            validate_with_index_info("200 OK", &info).await.unwrap();
        }
    }

    #[tokio::test]
    async fn backend_validation_rejects_missing_txindex() {
        for indexes in [
            "{}",
            r#"{"coinstatsindex":{"synced":true,"best_block_height":1}}"#,
        ] {
            let info = format!(r#"{{"result":{indexes},"error":null}}"#);
            let err = validate_with_index_info("200 OK", &info).await.unwrap_err();
            assert!(!err.is_retryable());
            assert!(err.to_string().contains("txindex=1"), "{err}");
        }
    }

    #[tokio::test]
    async fn backend_validation_retries_index_info_unavailable() {
        let err = validate_with_index_info("503 Service Unavailable", "")
            .await
            .unwrap_err();
        assert!(err.is_retryable());
        assert!(err.to_string().contains("txindex check failed"), "{err}");
    }

    /// Default (pooled) behavior: sequential requests reuse a single keep-alive connection.
    #[tokio::test]
    async fn test_conn_pool_enabled_reuses_connection() {
        use std::sync::atomic::Ordering;

        let (addr, connections) = spawn_counting_node().await;
        let client = node_client(addr, false);

        for _ in 0..3 {
            client.block_hash(0).await.unwrap().unwrap();
        }

        assert_eq!(connections.load(Ordering::SeqCst), 1);
    }

    /// With the pool disabled, every request establishes its own connection, so a
    /// locality-aware L4 proxy re-evaluates the upstream on each request instead of
    /// staying pinned to whichever backend the first connection landed on.
    #[tokio::test]
    async fn test_conn_pool_disabled_opens_fresh_connection_each_request() {
        use std::sync::atomic::Ordering;

        let (addr, connections) = spawn_counting_node().await;
        let client = node_client(addr, true);

        for _ in 0..3 {
            client.block_hash(0).await.unwrap().unwrap();
        }

        assert_eq!(connections.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    #[cfg(feature = "synced_node")]
    async fn test_client_local_liquid() {
        let client = init_client(Network::Liquid);
        test(client, Network::Liquid).await;
    }

    #[tokio::test]
    #[cfg(feature = "synced_node")]
    async fn test_client_local_liquid_testnet() {
        let client = init_client(Network::LiquidTestnet);
        test(client, Network::LiquidTestnet).await;
    }

    #[tokio::test]
    #[cfg(feature = "synced_node")]
    async fn test_client_local_bitcoin() {
        let client = init_client(Network::Bitcoin);
        test(client, Network::Bitcoin).await;
    }

    #[cfg(feature = "synced_node")]
    fn init_client(network: Network) -> Client {
        let args = Arguments {
            network,
            ..Arguments::default()
        };
        Client::new(&args).unwrap()
    }

    #[cfg(feature = "synced_node")]
    async fn test(client: Client, network: Network) {
        let (genesis_hash, genesis_txid, another_txid) = match network {
            Network::Liquid => (
                "1466275836220db2944ca059a3a10ef6fd2ea684b0688d2c379296888a206003",
                "45de9fd4cb0f2a63b3afc68d26403f0d3c773d6cf2f42508bd8e7d7704f267d7",
                None,
            ),
            Network::LiquidTestnet => (
                "a771da8e52ee6ad581ed1e9a99825e5b3b7992225534eaa2ae23244fe26ab1c1",
                "0471d2f856b3fdbc4397af272bee1660b77aaf9a4aeb86fdd96110ce00f2b158",
                None,
            ),
            Network::ElementsRegtest => (
                "c7af03b0774a3498a574902bd41045c1633fd40b69ca163345c5d9c78bfd6af7",
                "81c9570df1135a6bb7fb0f77a273561fddfd87bc62e7f265e94ffb01474ae578",
                None,
            ),
            Network::Bitcoin => (
                "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f",
                "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b",
                Some("0e3e2357e806b6cdb1f70b54c3a3a17b6714ee1f0e68bebb44a74b1efd512098"),
            ),
            Network::BitcoinTestnet => todo!(),
            Network::BitcoinTestnet4 => (
                "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043",
                "7aa0a7ae1e223414cb807e40cd57e667b718e42aaf9306db9102fe28912b7b4e",
                None,
            ),
            Network::BitcoinRegtest => (
                "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206",
                "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b",
                None,
            ),
            Network::BitcoinSignet => todo!(),
        };

        let genesis_hash = BlockHash::from_str(genesis_hash).unwrap();
        let genesis_txid = crate::be::Txid::from_str(genesis_txid).unwrap();

        let fetched = client.block_hash(0).await.unwrap().unwrap();
        assert_eq!(genesis_hash, fetched, "network:{network}");
        let genesis_block = client.block(genesis_hash, network.into()).await.unwrap();
        log::debug!("genesis_block: {genesis_block:?}");
        assert_eq!(genesis_block._block_hash(), genesis_hash);
        let block = client.block(genesis_hash, network.into()).await.unwrap();
        assert_eq!(block._block_hash(), genesis_hash);
        assert_eq!(
            block.transactions_iter().next().unwrap().txid(),
            genesis_txid
        );

        // Genesis transaction cannot be fetched via REST API in Bitcoin networks
        // It's only available embedded within the genesis block
        match network.into() {
            crate::be::Family::Elements => {
                let genesis_tx = client.tx(genesis_txid, network.into()).await.unwrap();
                assert_eq!(genesis_tx.txid(), genesis_txid);
            }
            crate::be::Family::Bitcoin => {
                // Skip genesis transaction fetch for Bitcoin networks
                // The genesis transaction is special and not indexed in Bitcoin Core
                log::debug!("Skipping genesis transaction fetch for Bitcoin network");
            }
        }
        client.mempool(false).await.unwrap();

        match network.into() {
            Family::Bitcoin => {
                let support_verbose = client.mempool(true).await.is_ok();
                assert!(support_verbose);
            }
            Family::Elements => {
                let support_verbose = client.mempool(true).await.is_ok();
                assert!(!support_verbose);
            }
        }

        if let Some(another_txid) = another_txid {
            let another_txid = crate::be::Txid::from_str(another_txid).unwrap();
            let another_tx = client.tx(another_txid, network.into()).await.unwrap();
            assert_eq!(another_tx.txid(), another_txid);
        }

        let header = client
            .block_header(genesis_hash, network.into())
            .await
            .unwrap();
        assert_eq!(block.header(), header);
        assert_eq!(header.block_hash(), genesis_hash, "network:{network}");

        let header_json = client
            .block_header_json(genesis_hash, network.into())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(header_json.hash, genesis_hash);
        match network {
            Network::Bitcoin => {
                let block_1 = "00000000839a8e6886ab5951d76f411475428afc90947ee320161bbf18eb6048";
                assert_eq!(
                    header_json.nextblockhash,
                    Some(BlockHash::from_str(block_1).unwrap())
                );
            }
            Network::BitcoinTestnet4 => {
                let block_1 = "0000000012982b6d5f621229286b880e909984df669c2afabb102ce311b13f28";
                assert_eq!(
                    header_json.nextblockhash,
                    Some(BlockHash::from_str(block_1).unwrap())
                );
            }
            Network::Liquid => {
                let block_1 = "afafbbdfc52a45e51a3b634f391f952f6bdfd14ef74b34925954b4e20d0ad639";
                assert_eq!(
                    header_json.nextblockhash,
                    Some(BlockHash::from_str(block_1).unwrap())
                );
            }
            Network::LiquidTestnet => {
                let block_1 = "f1fedb4e9f09f0e30181432379aa33b60fa044165f951be58614e614b9f884ca";
                assert_eq!(
                    header_json.nextblockhash,
                    Some(BlockHash::from_str(block_1).unwrap())
                );
            }
            _ => {
                assert_eq!(header_json.nextblockhash, None, "network:{network}");
            }
        }

        let fee_estimates = client.fee_estimates().await.unwrap();
        assert!(fee_estimates.values().all(|&f| f > 0.0));
    }
}
