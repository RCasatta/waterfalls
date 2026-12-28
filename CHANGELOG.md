# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/2.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- The prometheus `/metrics` endpoint exposes again the `process_*` metrics (CPU time, resident
  and virtual memory, open file descriptors, threads, start time) on Linux, used by the
  Grafana dashboard.
- `waterfalls_connection_errors_total{kind="incomplete_message"}` counts the connections closed
  by the client before sending a whole request, now logged at debug instead of error.
- `--metrics-listen <ip:port>` (`METRICS_LISTEN` environment variable) starts a dedicated
  listener serving only the prometheus `/metrics` endpoint, so it can be bound to a loopback
  or private interface separate from the public one. When set, the public listener no
  longer serves `/metrics` and returns 404.
- `--allow-legacy-script-hash` (`ALLOW_LEGACY_SCRIPT_HASH` environment variable) allows
  starting on a database created by a previous release, see the breaking change below.
- The database records a format version, and a database with a format version newer than the
  running binary supports is refused at startup.
- `--max-descriptor-paths` (`MAX_DESCRIPTOR_PATHS`, default 2) and `--max-descriptor-keys`
  (`MAX_DESCRIPTOR_KEYS`, default 20) bound the descriptors accepted by the descriptor
  endpoints: the number of paths a descriptor expands to (2 with `<0;1>`), and the number of
  keys it contains.
- `--max-node-requests` (`MAX_NODE_REQUESTS`, default 8) bounds the requests the HTTP handlers
  make to the node at the same time, the others wait. bitcoind queues 16 RPC requests by
  default (`-rpcworkqueue`), shared with block indexing and mempool sync.
- `--max-derivations-per-request` (`MAX_DERIVATIONS_PER_REQUEST`) bounds the derivation
  indexes a descriptor request can derive, over all its paths. Indexes already in the
  derivation cache are not counted, and the cost of an index is bounded by
  `--max-descriptor-keys`. The default is `--max-descriptor-paths` times the 1000 indexes
  scanned per path in a page, 2000 with the default paths, so that a full page fits.

- `--write-stall-timeout-seconds` (`WRITE_STALL_TIMEOUT_SECONDS`, default 30) closes a
  connection of the public listener when a write to the client makes no progress for that
  long, freeing the response of a client that stopped reading. Progress resets it, so a slow
  but steady client is not cut off. Such closures are counted by
  `waterfalls_connection_errors_total{kind="write_stall"}`.

- `--max-connections` (`MAX_CONNECTIONS`, default 200) bounds the connections served at the
  same time by the public listener. A connection holds its slot until it closes, so this
  bounds the memory held by responses being sent. A connection over the limit is answered
  503 `TooManyConnections` with `Retry-After: 1` and closed, counted by
  `waterfalls_connection_errors_total{kind="max_connections"}`. At most `--max-connections`
  connections are being answered 503 at the same time, the others are closed without a
  response, counted by `kind="max_connections_closed"`. A connection streaming a
  `/v1/subscribe` response gives back its slot, subscriptions are bounded by
  `--max-active-subscriptions`; the stream response now has `Connection: close`.

### Changed

- Building needs Rust 1.88 (was 1.85), see `rust-toolchain.toml`.
- **Breaking:** waterfalls responses are signed only when the request asks for it with
  `sign=true`. Without it, the `X-Content-Signature`, `X-Content-Digest` and
  `X-Server-Address` headers are omitted. Signing hashes the whole response, which is costly
  for large ones, and most clients, like LWK, do not check the signature.
- **Breaking:** `--max-txs-seen` defaults to 25 (was 100), so that the largest descriptor
  response is about 10 MB of JSON (2 paths x 1000 scripts x 25 entries). Clients follow
  `has_more` more often, and `utxo_only` returns `UtxoOnlyHistoryTooLarge` for scripts with
  more than 25 entries. The worst-case memory of the responses being sent,
  `--max-connections` x `--max-descriptor-paths` x 1000 x `--max-txs-seen` x ~200 bytes, is
  logged at startup: about 2 GB with the defaults.
- **Breaking:** mempool entries count toward `--max-txs-seen`. The history of a script is
  its confirmed entries followed by its mempool entries, paged `--max-txs-seen` at a time:
  a script whose confirmed and mempool entries together exceed it is listed in `has_more`,
  and its mempool entries come on the page where the confirmed history ends, also for
  `addresses=<addr>&page=N` with `N > 0`, which had confirmed entries only. Before, every
  mempool entry was added to page 0 on top of the cap. `utxo_only` returns
  `UtxoOnlyHistoryTooLarge` for such a script, and `/address/:address/txs` returns the first
  page, mempool included.
- **Breaking:** new databases hash scripts with SipHash-2-4 and a random 128-bit key, instead
  of FxHash with a random 64-bit salt. The script hash cannot change without reindexing, so
  starting on a database created by a previous release fails: point `--db-dir` to an empty
  directory to reindex with the keyed script hash, or pass `--allow-legacy-script-hash` to keep
  using the existing database. To avoid downtime, index into a new `--db-dir` with a second
  instance while the current one keeps serving, then switch. A new database has format
  version 2, stored in a new `meta` column family: previous releases refuse to open it, so
  a deployment on a new database cannot be rolled back to them. A database of a previous
  release opened with `--allow-legacy-script-hash` is left unchanged.
- **Breaking:** descriptors expanding to more than 2 paths (e.g. `<0;1;2>`) or with more than
  20 keys are rejected with HTTP 400 by default. Raise `--max-descriptor-paths` or
  `--max-descriptor-keys` to accept them.
- **Breaking:** descriptor requests needing to derive more indexes than
  `--max-derivations-per-request` (2000 by default) fail with HTTP 400 (`TooManyDerivations`).
  Raise it to allow them. Subscriptions are not expanded by a request that has used up its
  derivations, a later request expands them.
- Waterfalls responses no longer mix data from before and after a block indexed or reorged
  while the request is served: the tip, the history and its block hashes now always come
  from the same indexed blocks. The request is retried internally; if blocks keep changing
  it fails with `503 Service Unavailable` and `Retry-After: 1`, a new transient error
  clients should retry. The same applies to `/address/{address}/txs`, which no longer
  returns confirmed entries with a null `block_hash`. See `docs/consistency.md`.
- With `--add-cors`, responses carry `Access-Control-Expose-Headers: Retry-After`, so
  browser clients can read when to retry a 503.
- The process now exits with an error when the block indexing task panics. It used to keep
  serving data no longer following the chain; with the block snapshot it would have answered
  every waterfalls request with a 503 after a 2 seconds wait.
- Startup now fails with a clear error when `--node-url` (`NODE_URL`) does not start with `http://`.
  Waterfalls talks plain HTTP to the node and has no TLS support: an `https://` URL used to
  fail the backend preflight and be retried forever instead of being reported.
- `/metrics` responses no longer carry a `Cache-Control` header: it reused the
  `--cache-control-seconds` value meant for blockchain data, which could let a caching proxy
  serve stale metrics to scrapers.
- Block indexing no longer computes every transaction id twice: the txids computed while
  indexing a block are reused to drop its transactions from the mempool view.
- Script derivation runs on tokio's blocking thread pool instead of the async workers, at most
  one derivation per core at a time, so requests deriving many scripts don't delay the other
  requests.

### Deprecated

- Serving `/metrics` on the public listener. It still happens when `--metrics-listen` is
  not set, with a warning at startup, but a future release will stop doing it by default.
  Set `--metrics-listen` to keep scraping metrics.

### Fixed

- `--max-active-subscriptions` and `--max-scripts-per-subscription` default to 5000 and 2000
  as intended, they were 100 and 500.
- `utxo_only` waterfalls responses no longer include outputs spent by a mempool transaction,
  confirmed or not. A client trusting them as unspent, like LWK 0.20, counted those
  outputs in its balance until the spending transaction confirmed.
- `/v1/subscribe` refused because the descriptor would watch too many scripts returns HTTP 400
  `Subscription(TooManyScripts)`, and refused because the maximum number of active subscriptions
  is reached returns HTTP 503 `Subscription(TooManySubscriptions)` with `Retry-After: 10`, instead
  of HTTP 500.
- A malformed address (in `addresses` or `/address/<address>/txs`) and a malformed transaction
  in the `POST /tx` body now return HTTP 400 with `InvalidAddress` or `InvalidTx`, instead of
  HTTP 500. An address of another network returns 400 `WrongNetwork`, also on Bitcoin.
- Rolling back a block now atomically removes its stored hash and timestamp, so restarting
  before a replacement block is indexed cannot restore the rolled-back block as the tip.
- An age-encrypted descriptor whose header is valid but whose payload is corrupted now returns
  HTTP 422 instead of panicking the connection task.
- Script derivation no longer holds the shared derivation cache lock, so a request deriving
  many scripts does not block the other requests needing the cache.
- Requests to the node made by the HTTP handlers (`POST /tx`, `/tx/<txid>/raw`,
  `/block/<hash>/header` and `/fee-estimates`) no longer wait for each other, a slow broadcast
  or a lookup retrying while the node is busy used to block them all. Their concurrency is
  bounded by `--max-node-requests`.
- Concurrent `/fee-estimates` requests finding the cached estimates expired make a single
  request to the node, instead of one each.
- `/fee-estimates` answers a `Cache-Control` `max-age` of the seconds left until the cached
  estimates are refreshed, instead of always 30 seconds.
- `/tx/<txid>/raw` and `/block/<hash>/header` give up after `--request-timeout-seconds` when the
  node keeps answering 503, with HTTP 503 `NodeUnavailable` and `Retry-After: 1`, instead of
  retrying forever and holding one of the `--max-node-requests` slots.
- Descriptors longer than 8192 bytes are rejected with HTTP 400 before any scan, bounding the
  work a single request can cause.
- Descriptors nested deeper than 64 levels, counting parentheses and miniscript wrappers
  (e.g. `elnnnn…:1`), are rejected with HTTP 400 before parsing. elements-miniscript recursed
  once per wrapper letter while parsing, which could overflow the stack.
- Descriptors with a hardened wildcard (`/*h` or `/*'`) or a hardened step after the xpub
  (e.g. `xpub/0'/*`) are rejected with HTTP 400. They cannot be derived from public keys, and
  deriving one panicked the request task. Hardened steps in the key origin are still accepted.
- Descriptor expansion and script derivation errors in HTTP handlers now return an error
  response instead of panicking the connection task.
- Store (RocksDB) reads and writes no longer run directly on the async runtime: HTTP handlers,
  the mempool sync and the block indexing loop now offload them to tokio's blocking thread
  pool. A slow disk read stalled every other task on the same worker, and could hang the
  whole server under load on a `current_thread` runtime (#53). Store errors in HTTP handlers
  now return a 500 response instead of panicking the connection task.
- A transaction confirmed by a new block no longer disappears from responses for up to
  about a second, between leaving the node mempool and its block being indexed. Wallets
  syncing in that window dropped it, and their balance briefly jumped.
- `/v1/subscribe` checks `--max-scripts-per-subscription` before doing the work for the
  request, reducing the resources a refused request uses.
- The mempool sync treats a non-200 answer of the node's REST mempool as an error, instead of
  parsing its body, which an error body that is valid JSON turned into an empty mempool.
- `/tx/<txid>/raw` and `/block/<hash>/header` answer HTTP 404, as documented, for what the node
  does not know, and HTTP 503 `NodeUnavailable` with `Retry-After: 1` when the request to the
  node fails. Both were HTTP 500 `CannotFindTx` or `CannotFindBlockHeader`: clients could not
  tell a transaction or block that does not exist from a node failure, nor that only the latter
  is worth retrying.

### Removed

- **Breaking:** the Esplora backend. The `--use-esplora` and `--esplora-url` options
  (`USE_ESPLORA` and `ESPLORA_URL` environment variables) are gone: waterfalls now always
  fetches data from a bitcoind/elementsd node through its REST and RPC interfaces, so node
  RPC credentials are always required. Configurations still passing the removed options,
  as flags or environment variables, fail to start.
- The `esplora` Cargo feature and the `esplora` and `dockerImageEsplora` Nix outputs.

[Unreleased]: https://github.com/Blockstream/waterfalls/compare/0.10.0...HEAD
