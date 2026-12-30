# Waterfalls API Documentation

This document describes all available API endpoints for the Waterfalls server, which provides blockchain data indexing and querying capabilities for Bitcoin and Elements/Liquid networks.

## Response Behavior

### HEAD Requests

All GET endpoints also support HEAD requests. A HEAD response has the same status and headers as the corresponding GET response, including `Content-Length`, but has an empty body.

## Waterfalls Endpoints

These endpoints provide transaction history and UTXO data for descriptors or addresses. Available in both JSON and CBOR formats.

### Waterfalls Data (JSON)
```
GET /v2/waterfalls?<query_params>
```

### Waterfalls Data (CBOR)
```
GET /v2/waterfalls.cbor?<query_params>
```

**Note:** v1 exists for compatibility and v3 endpoints have been removed and return 404.

**Query Parameters:**

- `descriptor` (string): Bitcoin/Elements descriptor (plain text or encrypted with server key)
  - Cannot be used together with `addresses`
  - Supports encryption using age encryption with server's public key
  - Network validation: mainnet descriptors (xpub) cannot be used on testnet/regtest
  - Descriptor limits, see [Descriptor limits](#descriptor-limits)
  
- `addresses` (string): Comma-separated list of Bitcoin/Elements addresses
  - Cannot be used together with `descriptor`
  - Maximum addresses limited by server configuration
  - Addresses cannot be blinded (confidential)
  
- `page` (integer, optional): Page number for pagination (default: 0)
  - For `descriptor`, this selects the derivation window
  - For `addresses`, pagination is supported only when exactly one address is supplied
  - When more than one address is supplied, `page` may be omitted or set to `0`
  - Requests with more than one address and `page > 0` return `400`

- `to_index` (integer, optional): Maximum derivation index for descriptors (default: 0)

- `utxo_only` (boolean, optional): Return only unspent outputs (default: false)
  - If any requested script has more history than the server-side truncation threshold, mempool entries included, the request returns `400 UtxoOnlyHistoryTooLarge`

- `sign` (boolean, optional): Sign the response with the server key (default: false), see [Message Signing](#security-features)

**History truncation:**

- To avoid unbounded responses on highly reused addresses, Waterfalls caps the number of `TxSeen` entries returned for a single script pubkey, mempool entries included
- The server-side cap is configurable with `--max-txs-seen` (or `MAX_TXS_SEEN`) and defaults to `25`
- Truncation is applied independently to each script/address result
- The history of a script is its confirmed entries, oldest first, followed by its mempool entries, in the order the server saw them; a page has at most `--max-txs-seen` entries of it
- For `addresses=<single_address>`, clients can continue the history by increasing `page`
- Mempool entries come on the page where the confirmed history ends, which is not page `0` when the confirmed history alone fills it
- Descriptor responses do not page the history of a single derived address; instead, `has_more` lists the concrete derived addresses whose history was truncated so the client can continue via the `addresses` endpoint
- For descriptor-derived scripts that do not have an address representation (for example bare scripts), `has_more` contains a sentinel string of the form `non_address_script:<derivation_index>`

**Response Format (JSON):**
```json
{
  "txs_seen": {
    "descriptor_or_addresses": [
      {
        "txid": "transaction_id",
        "height": 12345,
        "block_hash": "block_hash",
        "block_timestamp": 1234567890,
        "v": 1
      }
    ]
  },
  "has_more": [
    "truncated_address_1"
  ],
  "page": 0,
  "tip": "current_tip_hash"
}
```

**Response fields:**

- `txs_seen`: Transaction history grouped by descriptor key or by the literal `"addresses"` key
- `has_more` (array of strings, optional): Usually concrete addresses whose history, mempool entries included, was truncated on this response page. For descriptor-derived scripts without an address form, entries use the sentinel format `non_address_script:<derivation_index>`
- `page`: Echoes the requested page
- `tip`: Current tip block hash

**Differences between v1 and v2:**
- v2 includes `tip` field in response

**Consistency:** all the data in a response, tip included, comes from the same indexed
blocks. If blocks keep being indexed while the request is served, the server returns
`503 Service Unavailable` with `Retry-After: 1`. The chain can still change between
requests: clients paging through results should compare the tip of each response. See
[consistency.md](consistency.md).

### Waterfalls Data with Full Tip Metadata (v4)

```
GET /v4/waterfalls?<query_params>
GET /v4/waterfalls.cbor?<query_params>
```

The v4 endpoints accept the same query parameters as v2 but return extended tip metadata including block height. This is particularly useful for Bitcoin, where the block height cannot be derived from the header alone.

**Response Format (JSON):**
```json
{
  "txs_seen": {
    "descriptor_or_addresses": [
      {
        "txid": "transaction_id",
        "height": 12345,
        "block_hash": "block_hash",
        "block_timestamp": 1234567890,
        "v": 1
      }
    ]
  },
  "has_more": [
    "truncated_address_1"
  ],
  "page": 0,
  "tip_meta": {
    "b": "current_tip_block_hash",
    "t": 1234567890,
    "h": 876543
  }
}
```

**Differences between v2 and v4:**
- v4 returns `tip_meta` object instead of `tip` hash string
- `tip_meta` contains:
  - `b` (string): Block hash of the current tip
  - `t` (integer): Block timestamp (Unix epoch seconds)
  - `h` (integer): Block height
- v2 and v4 both support history truncation and the optional `has_more` field

### Last Used Index
```
GET /v1/last_used_index?descriptor=<descriptor>
```

Returns the highest derivation index that has been used (has transaction history) for both external and internal chains. This is useful for quickly determining the next unused address without downloading full transaction history.

**Query Parameters:**

- `descriptor` (string, required): Bitcoin/Elements descriptor (plain text or encrypted with server key)
  - Supports encryption using age encryption with server's public key
  - Network validation: mainnet descriptors (xpub) cannot be used on testnet/regtest

The indexes and the `tip` are not read from the same indexed blocks: a block indexed while
the request is served can be counted in the indexes and not in the `tip`, or the opposite
during a reorg. See [consistency.md](consistency.md).

**Response Format (JSON):**
```json
{
  "external": 42,
  "internal": 15,
  "tip": "current_tip_hash"
}
```

**Response Fields:**

- `external` (integer or null): Last used index on the external (receive) chain, or null if no addresses have been used
- `internal` (integer or null): Last used index on the internal (change) chain, or null if no addresses have been used  
- `tip` (string, optional): Current blockchain tip hash for reference

**Use Case:**

This endpoint is optimized for applications that only need to know the next unused address index (e.g., Point of Sale systems) without the overhead of downloading full transaction history or computing balances.

**Example:**

To get the next unused external address, use index `external + 1` (or index `0` if `external` is null).

### Descriptor Subscription
```
GET /v1/subscribe?descriptor=<descriptor>
```

Opens a Server-Sent Events (SSE) stream that notifies the client when a descriptor may have new activity. The notification is only a hint; clients should perform the normal Waterfalls scan after receiving an event.

**Query Parameters:**

- `descriptor` (string, required): Bitcoin/Elements descriptor (plain text or encrypted with server key)
  - Supports encryption using age encryption with server's public key
  - Network validation: mainnet descriptors (xpub) cannot be used on testnet/regtest
  - Must have a wildcard

**Subscription Range:**

- The descriptor does not need to have been scanned before subscribing
- If the descriptor has never been scanned, the server performs an internal bounded usage scan before opening the stream
- The server tracks the highest used derivation index observed during scans and first-time subscriptions
- Subscriptions watch scripts up to `max_used_index + GAP_LIMIT`; if no used index is found, the initial gap window is watched

**Response:**

- Status: `200 OK`
- Content-Type: `text/event-stream`
- The stream starts with a comment event:

```text
: ready

```

While the subscription is idle, the server sends an SSE comment every 30 seconds to keep the
connection alive:

```text
: keepalive

```

When an update is available, the server sends:

```text
event: update
data: {"type":"mempool","tip":{"height":12345,"block_hash":"current_tip_hash","timestamp":1234567890}}

```

**Event Data:**

- `type` (string): Event type
- `tip` (object, optional): Latest known chain tip when the event is sent
  - `height` (number): Tip block height
  - `block_hash` (string): Tip block hash
  - `timestamp` (number): Tip block timestamp as Unix epoch seconds

**Event Types:**

- `tip`: a new block was indexed, but no watched script changed for this subscription
- `block`: a new block was indexed and a watched script changed for this subscription
- `mempool`: a watched script appeared in a newly observed mempool transaction
- `reorg`: a chain reorganization happened; clients should rescan because affected scripts are not filtered precisely

For each newly indexed block, each subscription receives either `block` or `tip`, not both. Mempool removals do not emit `mempool` events. In the common confirmation path, the server emits `mempool` when the transaction first appears and `block` after the confirming block is indexed.

**Watched Range:**

- A subscription watches, for each wildcard descriptor, derivation indexes from 0 up to the highest used index known by the server plus the gap limit (20)
- Active subscriptions expand automatically when a later Waterfalls scan of the same descriptor finds a higher used index, so clients following the scan-on-update behavior below keep watching the next gap window without re-subscribing
- A transaction to a newly covered index that arrives between the scan and the expansion may not emit an event
- The watched range is capped by the server's maximum scripts per subscription

**Client Behavior:**

- To avoid missing updates between an initial scan and subscription setup, clients should open the subscription first, then run the usual Waterfalls scan
- Treat events as invalidation hints, not as wallet updates
- On any `update` event, run the usual Waterfalls scan to obtain authoritative history and tip state
- On reconnect, re-open the subscription, then run a Waterfalls scan, because events may have been missed while disconnected

## Base Endpoints

### Server Information

#### Get Server Public Key
```
GET /v1/server_recipient
```
Returns the server's public key for encryption purposes.

**Response:** Plain text string containing the public key

#### Get Server Address  
```
GET /v1/server_address
```
Returns the server's Bitcoin/Elements address for message signing verification.

**Response:** Plain text string containing the address

#### Time Since Last Block
```
GET /v1/time_since_last_block
```
Returns the time elapsed since the last block and a freshness indicator.

**Response:** Plain text describing time elapsed and status (e.g., "120 seconds since last block, less than 10 minutes")

#### Build Information
```
GET /v1/build_info
```
Returns build and version information including git commit ID.

**Response (JSON):**
```json
{
  "version": "0.9.4",
  "git_commit": "a1b2c3d4e5f6789..."
}
```



## Blockchain Data Endpoints

### Get Tip Hash
```
GET /blocks/tip/hash
```
Returns the hash of the current blockchain tip.

**Response:** Plain text string containing the block hash

### Get Block Hash by Height
```
GET /block-height/{height}
```
Returns the block hash for a specific block height.

**Parameters:**
- `height` (integer): Block height

**Response:** Plain text string containing the block hash, or 404 if not found

### Get Block Header
```
GET /block/{hash}/header
```
Returns the block header for a specific block hash.

**Parameters:**
- `hash` (string): Block hash

**Response:** Hex-encoded block header, or 404 if not found

### Get Raw Transaction
```
GET /tx/{txid}/raw
```
Returns the raw transaction data.

**Parameters:**
- `txid` (string): Transaction ID

**Response:** Binary transaction data (application/octet-stream)

When the block of the transaction is too deep to be reorged out, it's in the headers, with the same
values of the [status](#get-transaction-status):

```
X-Block-Height: 102
X-Block-Hash: <hash>
X-Block-Time: 1798468297
```

The headers are optional: without them the transaction may still be confirmed, ask for its status.
They are missing if the block is less than `--reorg-data-keep-heights` (default 6) blocks below the
tip, always if the option is 0 or without `--db-dir`, and while the server is indexing blocks far
from the tip of the node.

The response is immutable with the headers, and cacheable for `--cache-control-seconds` without.

### Get Transaction Status
```
GET /tx/{txid}/status
```
Returns whether a transaction is confirmed and in which block, in the format of the Esplora API.

**Parameters:**
- `txid` (string): Transaction ID

**Response (JSON):**
```json
{
  "confirmed": true,
  "block_height": 102,
  "block_hash": "<hash>",
  "block_time": 1798468297
}
```

An unconfirmed transaction has only `"confirmed": false`. A transaction in a block the server has
not indexed yet is unconfirmed, so `block_height` is never above the tip of the server.

The status comes from the node: a transaction is found right after its broadcast, while the
waterfalls endpoints return it from the next mempool sync. An unconfirmed status is not cacheable, a
confirmed one is as the [merkle proof](#get-transaction-merkle-proof).

Returns 404 with `CannotFindTx` if the transaction is neither in the chain nor in the mempool of
the node. Esplora returns an unconfirmed status instead.

### Get Transaction Merkle Proof
```
GET /tx/{txid}/merkle-proof
```
Returns the proof of inclusion of a confirmed transaction in its block, in the format of the
Esplora API.

**Parameters:**
- `txid` (string): Transaction ID

**Response (JSON):**
```json
{
  "block_height": 102,
  "merkle": ["<hash>", "<hash>"],
  "pos": 4
}
```

- `block_height`: height of the block including the transaction
- `merkle`: sibling hashes from the leaf to the root, in the byte order used to display txids.
  Empty if the block has only one transaction
- `pos`: 0-based position of the transaction in the block

To verify it, compare the resulting root with the one of the header of the block at
`block_height`. A reorg changes the proof, so it's cacheable for `--cache-control-seconds`, and
immutable when the block is at least `--reorg-data-keep-heights` (default 6) blocks below the tip:
the server can't handle a reorg that deep. It's never immutable if the option is 0, or without
`--db-dir`, since the in-memory store handles a reorg of any depth.

Returns 404 with `CannotFindTx` if the node doesn't know the transaction, or `TxNotConfirmed` if
it isn't in a block indexed by the server.

### Get Address Transactions
```
GET /address/{address}/txs
```
Returns transaction history for a specific address in Esplora-compatible format.

**Parameters:**
- `address` (string): Bitcoin/Elements address

**Notes:**
- Confirmed history is capped by the same server-side truncation threshold used by the waterfalls endpoints
- This endpoint currently returns only the first capped page of confirmed history, plus current mempool entries
- If an address has more history than the cap, older confirmed transactions are not returned by this endpoint
- Every confirmed entry has its `block_hash`: the history and the block hashes come from the
  same indexed blocks. If blocks keep being indexed while the request is served, the server
  returns `503 Service Unavailable` with `Retry-After: 1`. See [consistency.md](consistency.md).

**Response (JSON):**
```json
[
  {
    "txid": "transaction_id",
    "status": {
      "block_height": 12345,
      "block_hash": "block_hash_or_null"
    }
  }
]
```

## Fee Estimation

### Get Fee Estimates
```
GET /fee-estimates
```
Returns fee estimates for various confirmation targets in sat/vB (satoshis per virtual byte). The endpoint queries the connected node's RPC (`estimatesmartfee`).

**Response Format (JSON):**
 
The following is a non-exhaustive example, more keys are present:
```json
{
  "1": 10.5,
  "2": 8.2,
  "3": 7.5,
  "1008": 1.0
}
```

**Response Fields:**

The response is a JSON object where:
- **Key** (string): Confirmation target in blocks (e.g., "1", "6", "144")
- **Value** (float): Estimated fee rate in sat/vB for that confirmation target

**Confirmation Targets:**

The endpoint provides estimates for the following confirmation targets (in blocks):
- Short-term: 1-25 blocks
- Medium-term: 144 blocks (~1 day)
- Long-term: 504 blocks (~3.5 days), 1008 blocks (~1 week)

**Caching:**

Fee estimates are cached server-side for 30 seconds to reduce load on the underlying node.

## Transaction Operations

### Broadcast Transaction
```
POST /tx
```
Broadcasts a raw transaction to the network.

**Request Body:** Raw transaction hex string

**Response:**
- Success (200): Transaction ID
- Error (400): `InvalidTx` if the body is not a valid transaction, otherwise the error of the node

## Monitoring

### Prometheus Metrics
```
GET /metrics
```
Returns Prometheus-formatted metrics for monitoring.

**Response:** Text format metrics (text/plain)

Metrics expose operational details that wallet users don't need, so serve them on a
dedicated listener with `--metrics-listen <ip:port>` (`METRICS_LISTEN`), bound to a loopback
or private interface:

```
waterfalls --listen 0.0.0.0:3100 --metrics-listen 127.0.0.1:9100 ...
```

When `--metrics-listen` is set, `/metrics` is served only there and the public listener
returns 404 for it.

**Deprecated:** without `--metrics-listen`, `/metrics` is still served on the public
listener. A future release will stop doing so by default; set `--metrics-listen` to keep
scraping metrics.

## Descriptor limits

The descriptor endpoints (`/vN/waterfalls`, `/v1/last_used_index` and `/v1/subscribe`) refuse
with `400 InvalidDescriptor` a descriptor:

- longer than 8192 bytes
- expanding to more paths than `--max-descriptor-paths` (default 2, as `<0;1>`)
- with more keys than `--max-descriptor-keys` (default 20), counting every occurrence of a key
- with a hardened derivation step or wildcard after the xpub

A descriptor request deriving more indexes than `--max-derivations-per-request`, over all the
paths of the descriptor, fails with `400 TooManyDerivations`. The default, 2000, fits a full
page of 1000 indexes of each of the 2 default paths. Indexes the server has derived recently
are cached and not counted.

## Error Responses

The API returns appropriate HTTP status codes:

- `200 OK`: Successful request
- `400 Bad Request`: Invalid parameters or transaction broadcast failure
- `404 Not Found`: Resource not found (block, transaction, endpoint)
- `422 Unprocessable Entity`: Decryption failure (wrong identity used for encrypted descriptor)
- `500 Internal Server Error`: Server error
- `503 Service Unavailable`: The server cannot serve the request now (blocks are being indexed, the maximum of connections or of active subscriptions is reached)

Common error conditions:
- `AtLeastOneFieldMandatory`: Neither descriptor nor addresses provided
- `CannotSpecifyBothDescriptorAndAddresses`: Both descriptor and addresses provided
- `WrongNetwork`: Network mismatch (e.g., mainnet descriptor on testnet)
- `TooManyAddresses`: Exceeds maximum address limit
- `AddressCannotBeBlinded`: Blinded/confidential address provided
- `AddressPageRequiresSingleAddress`: `page > 0` was used with more than one address
- `UtxoOnlyHistoryTooLarge`: `utxo_only=true` was requested for a script whose history exceeds the truncation threshold
- `InvalidDescriptor`: Malformed descriptor, or one over the [descriptor limits](#descriptor-limits)
- `TooManyDerivations`: The descriptor request needs to derive more indexes than the server allows, see [descriptor limits](#descriptor-limits)
- `TooManyScripts` (400): The subscription would watch more scripts than the server allows, see the watched range of [Descriptor Subscription](#descriptor-subscription)
- `TooManyConnections` (503): The server is already serving its maximum number of connections (`--max-connections`), retry later, with `Retry-After: 1`. The connection is closed after this response. Under heavier overload, a connection may be closed without any response. An open subscription stream does not count toward this limit
- `TooManySubscriptions` (503): The server already has its maximum number of active subscriptions, retry later, with `Retry-After: 10`
- `InvalidAddress`: Malformed address
- `InvalidTx`: Malformed transaction in the `POST /tx` body (not valid UTF-8 or hex, or not a transaction)
- `InvalidTxid`: Malformed transaction ID
- `InvalidBlockHash`: Malformed block hash
- `CannotFindTx` (404): The node does not know the transaction, or for `/tx/{txid}/status` it has it only in a stale block
- `TxNotConfirmed` (404): The transaction has no merkle proof, because it's in the mempool or in a block which isn't in the indexed chain
- `CannotFindBlockHeader` (404): The node does not know the block
- `NodeUnavailable` (503): a `/tx/{txid}/...` endpoint or `/block/{hash}/header` got no answer from the node in time, for example while it answers 503 busy or starting, or found it failing; retry later, with `Retry-After: 1`

## Client Usage Examples

The codebase includes a `WaterfallClient` class with the following methods:

### Waterfalls Queries
```rust
// Query with descriptor (v2, JSON)
let (response, headers) = client.waterfalls(descriptor).await?;

// Query with addresses
let (response, headers) = client.waterfalls_addresses(&addresses).await?;

// Version-specific queries
let (response, headers) = client.waterfalls_v1(descriptor).await?;
let (response, headers) = client.waterfalls_v2(descriptor).await?;

// UTXO-only query
let (response, headers) = client.waterfalls_v2_utxo_only(descriptor).await?;

// Generic version with all parameters
let (response, headers) = client.waterfalls_version(
    descriptor, 
    version, 
    page, 
    to_index, 
    utxo_only
).await?;
```

### Blockchain Data
```rust
// Get current tip
let tip_hash = client.tip_hash().await?;

// Get block header
let header = client.header(block_hash).await?;

// Get transaction
let transaction = client.tx(txid).await?;

// Get address transactions
let txs_json = client.address_txs(&address).await?;
```

### Server Information
```rust
// Get server public key
let recipient = client.server_recipient().await?;

// Get server address
let address = client.server_address().await?;
```

### Transaction Broadcasting
```rust
// Broadcast transaction
let txid = client.broadcast(&transaction).await?;
```

## Security Features

- **Message Signing**: Waterfalls responses requested with `sign=true` include cryptographic signatures in headers:
  - `X-Content-Signature`: Message signature
  - `X-Content-Digest`: Content digest
  - `X-Server-Address`: Server address for verification

- **Encryption Support**: Descriptors can be encrypted using age encryption with the server's public key

- **CORS Support**: Configurable CORS headers for web client access

## Rate Limiting and Caching

- Responses include appropriate cache control headers
- Address and transaction endpoints have long cache times for confirmed data
- Mempool/tip data has shorter cache times or no caching
