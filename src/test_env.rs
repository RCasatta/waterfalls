use crate::{
    be::{self, Family},
    server::{inner_main, sign::p2pkh, Arguments, Network},
    LastUsedIndexResponse, WaterfallResponse,
};
use std::{
    collections::HashMap,
    error::Error,
    ffi::OsStr,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
    str::FromStr,
};

use age::x25519::{Identity, Recipient};
use anyhow::{bail, Context};
use bitcoin::{key::Secp256k1, secp256k1::All, NetworkKind, PrivateKey};
use bitcoind::{
    bitcoincore_rpc::{Client, RpcApi},
    get_available_port, BitcoinD, Conf,
};
use elements::{
    bitcoin::{Amount, Denomination},
    encode::{serialize_hex, Decodable},
    BlockHash,
};
use hyper::HeaderMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::oneshot::{self, Receiver, Sender};

pub struct TestEnv {
    #[allow(dead_code)]
    node: BitcoinD,
    handle: tokio::task::JoinHandle<Result<(), Box<dyn Error + Send + Sync>>>,
    tx: Sender<()>,
    client: WaterfallClient,
    metrics_client: Option<WaterfallClient>,
    base_url: String,
    server_key: Identity,
    wif_key: PrivateKey,
    secp: Secp256k1<All>,
    pub family: Family,
}

#[cfg(feature = "db")]
pub async fn launch<S: AsRef<OsStr>>(exe: S, path: Option<PathBuf>, family: Family) -> TestEnv {
    inner_launch(exe, path, family, None, true, false).await
}

#[cfg(feature = "db")]
pub async fn launch_with_max_txs_seen<S: AsRef<OsStr>>(
    exe: S,
    path: Option<PathBuf>,
    family: Family,
    max_txs_seen: usize,
) -> TestEnv {
    inner_launch(exe, path, family, Some(max_txs_seen), true, false).await
}

#[cfg(not(feature = "db"))]
pub async fn launch<S: AsRef<OsStr>>(exe: S, family: Family) -> TestEnv {
    inner_launch(exe, None, family, None, true, false).await
}

#[cfg(not(feature = "db"))]
pub async fn launch_with_max_txs_seen<S: AsRef<OsStr>>(
    exe: S,
    family: Family,
    max_txs_seen: usize,
) -> TestEnv {
    inner_launch(exe, None, family, Some(max_txs_seen), true, false).await
}

/// Launch a memory-backed server whose `/metrics` is served on a dedicated listener,
/// reachable through [`TestEnv::metrics_client`]
pub async fn launch_with_metrics_listen<S: AsRef<OsStr>>(exe: S, family: Family) -> TestEnv {
    inner_launch(exe, None, family, None, true, true).await
}

#[cfg(feature = "db")]
pub async fn launch_with_node(
    elementsd: BitcoinD,
    path: Option<PathBuf>,
    family: Family,
) -> TestEnv {
    inner_launch_with_node(elementsd, path, family).await
}

#[cfg(not(feature = "db"))]
pub async fn launch_with_node(elementsd: BitcoinD, family: Family) -> TestEnv {
    inner_launch_with_node(elementsd, None, family).await
}

#[cfg(feature = "db")]
pub async fn launch_with_node_no_generate(
    node: BitcoinD,
    path: Option<PathBuf>,
    family: Family,
) -> TestEnv {
    inner_launch_with_node_no_generate(node, path, family, None, false).await
}

async fn inner_launch_with_node(node: BitcoinD, path: Option<PathBuf>, family: Family) -> TestEnv {
    let test_env = inner_launch_with_node_no_generate(node, path, family, None, false).await;

    test_env.node_generate(1).await;

    test_env
        .node
        .client
        .call::<Value>("rescanblockchain", &[])
        .unwrap();

    test_env.node_generate(101).await;

    test_env
}

async fn inner_launch_with_node_no_generate(
    node: BitcoinD,
    path: Option<PathBuf>,
    family: Family,
    max_txs_seen: Option<usize>,
    metrics_listen: bool,
) -> TestEnv {
    let mut args = Arguments {
        node_url: Some(node.rpc_url()),
        derivation_cache_capacity: 10000,
        cache_control_seconds: 0,
        request_timeout_seconds: 10,
        header_read_timeout_seconds: 10,
        ..Default::default()
    };
    let available_port = get_available_port().unwrap();
    let socket_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), available_port);
    let base_url = format!("http://{socket_addr}");
    args.listen = Some(socket_addr);
    let metrics_base_url = if metrics_listen {
        let metrics_port = get_available_port().unwrap();
        let metrics_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), metrics_port);
        args.metrics_listen = Some(metrics_addr);
        Some(format!("http://{metrics_addr}"))
    } else {
        None
    };
    args.network = match family {
        Family::Bitcoin => Network::BitcoinRegtest,
        Family::Elements => Network::ElementsRegtest,
    };
    let server_key = Identity::generate();
    args.server_key = Some(server_key.clone());
    let wif_key = PrivateKey::generate(NetworkKind::Test);
    args.wif_key = Some(wif_key);
    args.max_addresses = 100;
    args.max_txs_seen = max_txs_seen;

    args.rpc_user_password_file = Some(node.params.cookie_file.clone());

    #[cfg(feature = "db")]
    {
        args.db_dir = path;
    }
    #[cfg(not(feature = "db"))]
    {
        if let Some(_) = path {
            panic!("specifying path without db feature");
        }
    }

    let (tx, rx) = oneshot::channel();
    let handle = tokio::spawn(inner_main(args, shutdown_signal(rx)));

    let client = WaterfallClient::new(base_url.to_string(), family);
    let metrics_client = metrics_base_url.map(|url| WaterfallClient::new(url, family));
    let secp = Secp256k1::new();

    TestEnv {
        node,
        handle,
        tx,
        client,
        metrics_client,
        base_url,
        server_key,
        wif_key,
        secp,
        family,
    }
}

/// Generate `block_num` blocks on `node` to a new wallet address, without any server involved.
/// Useful for tests that need to mine blocks while no server is running.
pub fn generate_blocks(node: &BitcoinD, block_num: u32) -> Vec<BlockHash> {
    let address: Value = node
        .client
        .call("getnewaddress", &["label".into(), "p2sh-segwit".into()])
        .unwrap();
    let result = node
        .client
        .call::<Value>("generatetoaddress", &[block_num.into(), address])
        .unwrap();

    result
        .as_array()
        .unwrap()
        .iter()
        .map(|v| BlockHash::from_str(v.as_str().unwrap()).unwrap())
        .collect()
}

pub fn launch_bitcoin<S: AsRef<OsStr>>(exe: S) -> BitcoinD {
    let mut conf = Conf::default();
    conf.args = vec!["-regtest", "-fallbackfee=0.0001", "-rest=1", "-txindex=1"];
    BitcoinD::with_conf(exe, &conf).unwrap()
}
pub fn launch_elements<S: AsRef<OsStr>>(exe: S) -> BitcoinD {
    let mut conf = Conf::default();
    let args = vec![
        "-fallbackfee=0.0001",
        "-dustrelayfee=0.00000001",
        "-chain=liquidregtest",
        "-initialfreecoins=2100000000",
        "-validatepegin=0",
        "-acceptdiscountct=1",
        "-txindex=1",
        "-rest=1",
    ];
    conf.args = args;
    conf.view_stdout = std::env::var("RUST_LOG").is_ok();
    conf.network = "liquidregtest";

    BitcoinD::with_conf(exe, &conf).unwrap()
}

async fn inner_launch<S: AsRef<OsStr>>(
    exe: S,
    path: Option<PathBuf>,
    family: Family,
    max_txs_seen: Option<usize>,
    generate_blocks: bool,
    metrics_listen: bool,
) -> TestEnv {
    let elementsd = match family {
        Family::Bitcoin => launch_bitcoin(exe),
        Family::Elements => launch_elements(exe),
    };
    if generate_blocks {
        inner_launch_with_node_with_max_txs_seen(
            elementsd,
            path,
            family,
            max_txs_seen,
            metrics_listen,
        )
        .await
    } else {
        inner_launch_with_node_no_generate(elementsd, path, family, max_txs_seen, metrics_listen)
            .await
    }
}

async fn inner_launch_with_node_with_max_txs_seen(
    node: BitcoinD,
    path: Option<PathBuf>,
    family: Family,
    max_txs_seen: Option<usize>,
    metrics_listen: bool,
) -> TestEnv {
    let test_env =
        inner_launch_with_node_no_generate(node, path, family, max_txs_seen, metrics_listen).await;

    test_env.node_generate(1).await;

    test_env
        .node
        .client
        .call::<Value>("rescanblockchain", &[])
        .unwrap();

    test_env.node_generate(101).await;

    test_env
}

impl TestEnv {
    pub fn node(&self) -> &BitcoinD {
        &self.node
    }

    pub async fn shutdown(self) {
        self.tx.send(()).unwrap();
        let _ = self.handle.await.unwrap();
        // BitcoinD will be automatically dropped here, calling its Drop implementation
    }

    /// Shut down the server and wait for it to exit, keeping the node alive so that a new
    /// server can be started against it, for example on the same database.
    pub async fn shutdown_server(self) -> BitcoinD {
        let TestEnv {
            node,
            handle,
            tx,
            client,
            metrics_client,
            ..
        } = self;
        // Close idle keep-alive connections first: every connection task holds the shared
        // state, and with it the database, until the connection is closed.
        drop(client);
        drop(metrics_client);
        tx.send(()).unwrap();
        let _ = handle.await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        node
    }

    /// Extract the BitcoinD node from this TestEnv, signaling the server to shutdown.
    /// Used in tests that need to restart the server with the same node.
    pub fn into_node(self) -> BitcoinD {
        // Signal shutdown but don't wait for it to complete
        let _ = self.tx.send(());
        self.node
    }

    pub fn network(&self) -> Network {
        match self.family {
            Family::Bitcoin => Network::BitcoinRegtest,
            Family::Elements => Network::ElementsRegtest,
        }
    }

    pub fn client(&self) -> &WaterfallClient {
        &self.client
    }

    /// Client of the dedicated metrics listener, if the server was launched with one
    pub fn metrics_client(&self) -> Option<&WaterfallClient> {
        self.metrics_client.as_ref()
    }

    pub fn server_recipient(&self) -> Recipient {
        self.server_key.to_public()
    }

    pub fn server_address(&self) -> bitcoin::Address {
        p2pkh(&self.secp, &self.wif_key)
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn send_to(&self, address: &be::Address, satoshis: u64) -> crate::be::Txid {
        let amount = Amount::from_sat(satoshis);
        let btc = amount.to_string_in(Denomination::Bitcoin);
        let val = self
            .node
            .client
            .call::<Value>("sendtoaddress", &[address.to_string().into(), btc.into()])
            .unwrap();
        crate::be::Txid::from_str(val.as_str().unwrap()).unwrap()
    }

    pub fn get_new_address(&self, kind: Option<&str>) -> be::Address {
        let kind = kind.unwrap_or("p2sh-segwit");
        let addr: Value = self
            .node
            .client
            .call("getnewaddress", &["label".into(), kind.into()])
            .unwrap();
        be::Address::from_str(addr.as_str().unwrap(), self.network()).unwrap()
    }

    /// Generate blocks on the node without waiting for waterfalls to index them.
    /// Useful for tests that expect the server to crash or be unavailable.
    pub fn node_generate_no_wait(&self, block_num: u32) -> Vec<BlockHash> {
        generate_blocks(&self.node, block_num)
    }

    /// generate `block_num` blocks and wait the waterfalls server had indexed them
    pub async fn node_generate(&self, block_num: u32) -> Vec<BlockHash> {
        let hashes = self.node_generate_no_wait(block_num);
        let last = hashes.last().unwrap();
        self.client.wait_tip_hash(*last).await.unwrap();
        hashes
    }

    pub fn list_unspent(&self) -> Vec<Input> {
        let val = self.node.client.call("listunspent", &[]).unwrap();
        serde_json::from_value(val).unwrap()
    }

    pub fn create_self_transanction(&self) -> be::Transaction {
        let inputs = self.list_unspent();
        let inputs_sum: f64 = inputs.iter().map(|i| i.amount).sum();
        let change = self.get_new_address(None).to_string();
        let fee = 0.00001000;
        let to_send = inputs_sum - fee;

        let param1 = serde_json::to_value(inputs).unwrap();

        let param2 = match self.family {
            Family::Bitcoin => serde_json::json!([{change: to_send}]),
            Family::Elements => serde_json::json!([{change: to_send},{"fee": fee}]),
        };

        let val = self
            .node
            .client
            .call::<Value>("createrawtransaction", &[param1, param2])
            .unwrap();
        let tx_hex = val.as_str().unwrap();
        be::Transaction::from_str(tx_hex, self.family).unwrap()
    }

    pub fn blind_raw_transanction(&self, tx: &elements::Transaction) -> elements::Transaction {
        let hex = serialize_hex(tx);
        let val = self
            .node
            .client
            .call::<Value>(
                "blindrawtransaction",
                &[serde_json::Value::String(hex), false.into()],
            )
            .unwrap();
        let tx_hex = val.as_str().unwrap();
        let bytes = hex_simd::decode_to_vec(tx_hex.as_bytes()).unwrap();
        elements::Transaction::consensus_decode(&bytes[..]).unwrap()
    }

    pub fn create_other_wallet(&self) -> Client {
        self.node.create_wallet("other_wallet").unwrap()
    }

    pub fn sign_raw_transanction_with_wallet(&self, tx: &be::Transaction) -> be::Transaction {
        let hex = tx.serialize_hex();
        let val = self
            .node
            .client
            .call::<Value>(
                "signrawtransactionwithwallet",
                &[serde_json::Value::String(hex)],
            )
            .unwrap();
        let tx_hex = val.get("hex").unwrap().as_str().unwrap();
        be::Transaction::from_str(tx_hex, self.family).unwrap()
    }

    /// Invalidate a block to trigger a reorg
    pub fn invalidate_block(&self, block_hash: BlockHash) {
        self.node
            .client
            .call::<Value>("invalidateblock", &[block_hash.to_string().into()])
            .unwrap();
    }

    /// The txids of a block according to the node, in the order of the block
    pub fn block_txids(&self, block_hash: BlockHash) -> Vec<crate::be::Txid> {
        let block = self
            .node
            .client
            .call::<Value>("getblock", &[block_hash.to_string().into()])
            .unwrap();
        serde_json::from_value(block["tx"].clone()).unwrap()
    }

    /// Create a raw transaction that spends specific UTXOs to a specific address
    pub fn create_transaction_spending(
        &self,
        inputs: &[Input],
        recipient: &be::Address,
        amount_btc: f64,
    ) -> be::Transaction {
        let param1 = serde_json::to_value(inputs).unwrap();

        let param2 = match self.family {
            Family::Bitcoin => serde_json::json!([{recipient.to_string(): amount_btc}]),
            Family::Elements => {
                let fee = 0.00001000;
                serde_json::json!([{recipient.to_string(): amount_btc}, {"fee": fee}])
            }
        };

        let val = self
            .node
            .client
            .call::<Value>("createrawtransaction", &[param1, param2])
            .unwrap();
        let tx_hex = val.as_str().unwrap();
        be::Transaction::from_str(tx_hex, self.family).unwrap()
    }
}

async fn shutdown_signal(rx: Receiver<()>) {
    rx.await.unwrap()
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Input {
    pub txid: String,
    pub vout: u32,
    pub amount: f64,
}

pub struct WaterfallClient {
    client: reqwest::Client,
    base_url: String,
    family: Family,
}

impl WaterfallClient {
    pub fn new(base_url: String, family: Family) -> Self {
        let client = reqwest::Client::new();
        Self {
            client,
            base_url,
            family,
        }
    }

    /// Call the waterfalls endpoint
    ///
    /// it can accept the bitcoin descriptor part of the ct descriptor in plaintext
    /// or encrypted with the server key
    pub async fn waterfalls(&self, desc: &str) -> anyhow::Result<(WaterfallResponse, HeaderMap)> {
        // this code is duplicated from waterfalls_version but we need to use the v3 endpoint which return a different object
        let descriptor_url = format!("{}/v2/waterfalls", self.base_url);

        let response = self
            .client
            .get(&descriptor_url)
            .query(&[("descriptor", desc)])
            .send()
            .await?;

        let headers = response.headers().clone();

        let body = response.text().await?;
        Ok((serde_json::from_str(&body)?, headers))
    }

    /// Call the waterfalls endpoint
    ///
    /// it accepts a list of addresses to search in the mempool and in the blockchain
    pub async fn waterfalls_addresses(
        &self,
        addressess: &[be::Address],
    ) -> anyhow::Result<(WaterfallResponse, HeaderMap)> {
        self.waterfalls_addresses_with_page_utxo_only(addressess, None, false)
            .await
    }

    pub async fn waterfalls_addresses_with_page(
        &self,
        addressess: &[be::Address],
        page: u32,
    ) -> anyhow::Result<(WaterfallResponse, HeaderMap)> {
        self.waterfalls_addresses_with_page_utxo_only(addressess, Some(page), false)
            .await
    }

    pub async fn waterfalls_addresses_utxo_only(
        &self,
        addressess: &[be::Address],
        utxo_only: bool,
    ) -> anyhow::Result<(WaterfallResponse, HeaderMap)> {
        self.waterfalls_addresses_with_page_utxo_only(addressess, None, utxo_only)
            .await
    }

    pub async fn waterfalls_addresses_with_page_utxo_only(
        &self,
        addressess: &[be::Address],
        page: Option<u32>,
        utxo_only: bool,
    ) -> anyhow::Result<(WaterfallResponse, HeaderMap)> {
        // this code is duplicated from waterfalls_version but we need to use the v3 endpoint which return a different object
        let descriptor_url = format!("{}/v2/waterfalls", self.base_url);

        let addresses_str = addressess
            .iter()
            .map(|a| a.to_string())
            .collect::<Vec<String>>()
            .join(",");

        let mut query_params = vec![("addresses", addresses_str)];
        if let Some(page) = page {
            query_params.push(("page", page.to_string()));
        }
        if utxo_only {
            query_params.push(("utxo_only", "true".to_string()));
        }

        let response = self
            .client
            .get(&descriptor_url)
            .query(&query_params)
            .send()
            .await?;

        let status = response.status().as_u16();
        let headers = response.headers().clone();
        let body = response.text().await?;
        if status != 200 {
            bail!("waterfalls response is not 200 but: {status} body is: {body}");
        }
        Ok((serde_json::from_str(&body)?, headers))
    }

    pub async fn waterfalls_v4(
        &self,
        desc: &str,
    ) -> anyhow::Result<(WaterfallResponse, HeaderMap)> {
        self.waterfalls_version(desc, 4, None, None, false).await
    }

    pub async fn waterfalls_v2(
        &self,
        desc: &str,
    ) -> anyhow::Result<(WaterfallResponse, HeaderMap)> {
        self.waterfalls_version(desc, 2, None, None, false).await
    }

    /// Like [`Self::waterfalls_v2`], asking for a signed response
    pub async fn waterfalls_v2_signed(
        &self,
        desc: &str,
    ) -> anyhow::Result<(WaterfallResponse, HeaderMap)> {
        self.waterfalls_version_inner(desc, 2, None, None, false, true)
            .await
    }

    pub async fn waterfalls_v1(
        &self,
        desc: &str,
    ) -> anyhow::Result<(WaterfallResponse, HeaderMap)> {
        self.waterfalls_version(desc, 1, None, None, false).await
    }

    pub async fn waterfalls_v2_utxo_only(
        &self,
        desc: &str,
    ) -> anyhow::Result<(WaterfallResponse, HeaderMap)> {
        self.waterfalls_version(desc, 2, None, None, true).await
    }

    pub async fn waterfalls_version(
        &self,
        desc: &str,
        version: u8,
        page: Option<u32>,
        to_index: Option<u32>,
        utxo_only: bool,
    ) -> anyhow::Result<(WaterfallResponse, HeaderMap)> {
        self.waterfalls_version_inner(desc, version, page, to_index, utxo_only, false)
            .await
    }

    async fn waterfalls_version_inner(
        &self,
        desc: &str,
        version: u8,
        page: Option<u32>,
        to_index: Option<u32>,
        utxo_only: bool,
        sign: bool,
    ) -> anyhow::Result<(WaterfallResponse, HeaderMap)> {
        let descriptor_url = format!("{}/v{}/waterfalls", self.base_url, version);

        let mut builder = self.client.get(&descriptor_url).query(&[
            ("descriptor", desc),
            ("utxo_only", utxo_only.to_string().as_str()),
        ]);
        if sign {
            builder = builder.query(&[("sign", "true")]);
        }

        if let Some(to_index) = to_index {
            builder = builder.query(&[("to_index", to_index.to_string().as_str())]);
        }
        if let Some(page) = page {
            builder = builder.query(&[("page", page.to_string().as_str())]);
        }

        let response = builder.send().await?;
        let status = response.status().as_u16();

        let headers = response.headers().clone();

        let body = response.text().await?;

        if status != 200 {
            bail!("waterfalls response is not 200 but: {status} body is: {body}");
        }

        Ok((
            serde_json::from_str(&body)
                .with_context(|| format!("failing parsing json for {desc} body:{body}"))?,
            headers,
        ))
    }

    /// Get the last used index for a descriptor
    ///
    /// Returns the highest derivation index that has been used for both external
    /// and internal chains.
    pub async fn last_used_index(&self, desc: &str) -> anyhow::Result<LastUsedIndexResponse> {
        let url = format!("{}/v1/last_used_index", self.base_url);

        let response = self
            .client
            .get(&url)
            .query(&[("descriptor", desc)])
            .send()
            .await?;

        let status = response.status().as_u16();
        let body = response.text().await?;

        if status != 200 {
            bail!("last_used_index response is not 200 but: {status} body is: {body}");
        }

        Ok(serde_json::from_str(&body)?)
    }

    pub async fn subscribe(&self, desc: &str) -> anyhow::Result<reqwest::Response> {
        let url = format!("{}/v1/subscribe", self.base_url);

        let response = self
            .client
            .get(&url)
            .query(&[("descriptor", desc)])
            .send()
            .await?;

        let status = response.status().as_u16();
        if status != 200 {
            let body = response.text().await?;
            bail!("subscribe response is not 200 but: {status} body is: {body}");
        }

        Ok(response)
    }

    pub async fn wait_waterfalls_non_empty(
        &self,
        bitcoin_desc: &str,
    ) -> anyhow::Result<WaterfallResponse> {
        for _ in 0..50 {
            let res = self.waterfalls_v2(bitcoin_desc).await.unwrap();
            if !res.0.is_empty() {
                return Ok(res.0);
            }

            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
        error_panic!("no non-empty result after 10s");
    }

    pub async fn tip_hash(&self) -> anyhow::Result<BlockHash> {
        let url = format!("{}/blocks/tip/hash", self.base_url);
        let response = self.client.get(&url).send().await?;
        let text = response.text().await?;
        Ok(BlockHash::from_str(&text)?)
    }

    pub async fn wait_tip_hash(&self, hash: BlockHash) -> anyhow::Result<()> {
        for _ in 0..50 {
            if let Ok(current) = self.tip_hash().await {
                if current == hash {
                    return Ok(());
                }
            }

            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
        error_panic!("no tip hash after 10s");
    }
    pub async fn header(&self, block_hash: BlockHash) -> anyhow::Result<be::BlockHeader> {
        let url = format!("{}/block/{}/header", self.base_url, block_hash);
        let response = self.client.get(&url).send().await?;
        let status_code = response.status().as_u16();
        if status_code != 200 {
            bail!("header response is not 200 but: {}", status_code);
        }
        let text = response.text().await?;
        be::BlockHeader::from_str(&text, self.family)
    }

    /// GET `path` returning the status code and the body, without checking the status
    pub async fn get_path(&self, path: &str) -> anyhow::Result<(u16, String)> {
        let url = format!("{}{}", self.base_url, path);
        let response = self.client.get(&url).send().await?;
        let status_code = response.status().as_u16();
        Ok((status_code, response.text().await?))
    }

    pub async fn server_recipient(&self) -> anyhow::Result<Recipient> {
        let url = format!("{}/v1/server_recipient", self.base_url);
        let response = self.client.get(&url).send().await?;
        let status_code = response.status().as_u16();
        if status_code != 200 {
            bail!("server_recipient response is not 200 but: {}", status_code);
        }
        let text = response.text().await?;

        Recipient::from_str(&text).or_else(|e| bail!("cannot parse recipient {}", e))
    }

    pub async fn server_address(&self) -> anyhow::Result<bitcoin::Address> {
        let url = format!("{}/v1/server_address", self.base_url);
        let response = self.client.get(&url).send().await?;
        let status_code = response.status().as_u16();
        if status_code != 200 {
            bail!("server_address response is not 200 but: {}", status_code);
        }
        let text = response.text().await?;

        bitcoin::Address::from_str(&text)
            .or_else(|e| bail!("cannot parse address {}", e))
            .map(|a| a.assume_checked())
    }

    pub async fn tx(&self, txid: crate::be::Txid) -> anyhow::Result<be::Transaction> {
        let url = format!("{}/tx/{}/raw", self.base_url, txid);
        let response = self.client.get(&url).send().await?;
        let status_code = response.status().as_u16();
        if status_code != 200 {
            bail!("tx response for {url} is not 200 but: {status_code}");
        }
        let bytes = response.bytes().await?;
        be::Transaction::from_bytes(&bytes, self.family)
    }

    pub async fn broadcast(&self, tx: &be::Transaction) -> anyhow::Result<crate::be::Txid> {
        let url = format!("{}/tx", self.base_url);
        let tx_hex = tx.serialize_hex();
        let response = self.client.post(&url).body(tx_hex).send().await?;
        let status_code = response.status().as_u16();
        let text = response.text().await?;
        if status_code == 200 {
            let txid = crate::be::Txid::from_str(&text)?;
            Ok(txid)
        } else {
            bail!("broadcast response is not 200 but: {status_code} text: {text}");
        }
    }

    pub async fn address_txs(&self, address: &be::Address) -> anyhow::Result<String> {
        let url = format!("{}/address/{}/txs", self.base_url, address);
        println!("url: {url}");
        let response = self.client.get(&url).send().await?;
        let status_code = response.status().as_u16();
        let text = response.text().await?;

        if status_code != 200 {
            bail!(
                "address_txs response is not 200 but: {} text: {}",
                status_code,
                text
            );
        }
        Ok(text)
    }

    pub async fn fee_estimates(&self) -> anyhow::Result<HashMap<u16, f64>> {
        let url = format!("{}/fee-estimates", self.base_url);
        let response = self.client.get(&url).send().await?;
        let status_code = response.status().as_u16();
        let text = response.text().await?;
        if status_code != 200 {
            bail!("fee_estimates response is not 200 but: {status_code} text: {text}");
        }
        Ok(serde_json::from_str(&text)?)
    }

    pub async fn unspent(&self, outpoint: &str) -> anyhow::Result<bool> {
        let url = format!("{}/v1/unspent/{}", self.base_url, outpoint);
        let response = self.client.get(&url).send().await?;
        let status_code = response.status().as_u16();
        let text = response.text().await?;

        match status_code {
            200 => {
                if text == "true" {
                    Ok(true)
                } else if text == "false" {
                    Ok(false)
                } else {
                    bail!("unexpected response: {}", text);
                }
            }
            404 => Ok(false),
            _ => bail!(
                "unspent response is not 200 or 404 but: {} text: {}",
                status_code,
                text
            ),
        }
    }
}
