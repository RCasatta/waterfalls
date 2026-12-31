# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/2.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.13.0] - 2026-12-31

### Added

- Multi-arch (amd64 and arm64) Docker images built with nix, published on tags
  as `ghcr.io/rcasatta/waterfalls`.
- `/tx/<txid>/raw` returns the block of the transaction in the `X-Block-Height`, `X-Block-Hash` and
  `X-Block-Time` headers, when it's too deep to be reorged out. Clients can skip the request to
  `/tx/<txid>/status`, needed only without the headers.

### Changed

- **Breaking:** `/tx/<txid>/raw` gets the transaction via RPC instead of REST, so the RPC user must
  be allowed to call `getrawtransaction`, if the node restricts it with `rpcwhitelist`.
- `/tx/<txid>/raw` responses are immutable only when they have the block in the headers, otherwise
  they are cached for `--cache-control-seconds`. They were always immutable.
- **Breaking:** the nix Docker image has the `waterfalls` binary as entrypoint, like the Dockerfile
  one, so options can be passed directly: `docker run <image> --network liquid`. Commands that
  include the binary path must drop it, and a shell needs `--entrypoint bash`.
- The nix Docker image is smaller: rocksdb is statically linked, instead of including the whole
  rocksdb package. The version is the same and existing databases can be opened.

### Fixed

- After a restart of the node, `POST /tx` and `/fee-estimates` failed until the server was restarted
  too, when the credentials were in the cookie file: the node writes a new one every time. The file
  given with `--rpc-user-password-file` is read again when the node refuses the credentials.
- **Breaking:** RPC credentials with characters special in a URL, such as `/` or `@`, work as they
  are. Percent-encoded ones must be replaced with the plain ones.

## [0.12.0] - 2026-12-29

### Added

- `GET /tx/{txid}/status` returns whether a transaction is confirmed and its block, in the format of
  the Esplora API. It's asked to the node, so a transaction is found right after its broadcast,
  before the mempool is synced. Unlike Esplora, an unknown transaction is a 404.
- `GET /tx/{txid}/merkle-proof` returns the proof of inclusion of a transaction in its block, in
  the format of the Esplora API. The txids of the last blocks used are cached in memory, to serve
  other transactions of the same blocks without requesting them to the node again.
- `--block-txids-cache-capacity` (`BLOCK_TXIDS_CACHE_CAPACITY`, default 100, minimum 2) sets for
  how many blocks the txids are cached.

### Changed

- **Breaking:** the server refuses to start if the node has no transaction index (`txindex=1`).
  It started, but answered 404 for every confirmed transaction. An index still being built is
  accepted with a warning. The RPC user must be allowed to call `getindexinfo`.
- Error responses have `Cache-Control: no-store`. A cache could keep a 404 for a transaction after
  its broadcast.

## [0.11.0] - 2026-12-28

### Added

- `GET /v1/subscribe?descriptor=<descriptor>` opens a Server-Sent Events stream notifying when
  a descriptor may have new activity, on mempool transactions, new blocks and reorgs. The
  watched range grows as scans find higher used indexes. `--max-active-subscriptions`
  (`MAX_ACTIVE_SUBSCRIPTIONS`, default 5000) and `--max-scripts-per-subscription`
  (`MAX_SCRIPTS_PER_SUBSCRIPTION`, default 2000) bound the subscriptions: over the first the
  request is refused with HTTP 503 and `Retry-After: 10`, over the second with HTTP 400.
- `GET /fee-estimates` returns the fee estimates of the node in sat/vB by confirmation target,
  cached for 30 seconds.
- Bitcoin testnet4 support, `--network bitcoin-testnet4`, listening on port 3107 by default.
- `HEAD` requests are answered like the corresponding `GET`, without the body. They returned 404.
- `--rpc-user-password-file` (`RPC_USER_PASSWORD_FILE`) reads the node RPC credentials from a
  file, such as the node cookie file.
- `--zmq-endpoint` (`ZMQ_ENDPOINT`) subscribes to the raw transactions of the node, to have them
  already cached when syncing the mempool.
- `--server-timing` (`SERVER_TIMING`) adds a `Server-Timing` header with the total processing
  time to the responses of the descriptor endpoint.
- `--node-disable-conn-pool` (`NODE_DISABLE_CONN_POOL`) opens a new connection for every request
  to the node, for nodes behind a proxy that would pin a kept-alive connection to a backend.
- `--header-read-timeout-seconds` (`HEADER_READ_TIMEOUT_SECONDS`, default 10) closes connections
  that are too slow sending the request headers.
- `--mempool-sleep-between-cycles-ms` (`MEMPOOL_SLEEP_BETWEEN_CYCLES_MS`, default 500) sets the
  delay between mempool syncs, which was 1 second.
- `--reorg-data-keep-heights` (`REORG_DATA_KEEP_HEIGHTS`, default 6) sets for how many recent
  blocks the data needed to roll them back is kept in the database.
- Prometheus metrics for subscription notifications, unique descriptors, highest used index of
  descriptors, new mempool transactions and duration of the mempool requests to the node.
- Multi-arch (amd64 and arm64) Docker images published as `blockstream/waterfalls`.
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

- **Breaking:** the history of a script is paged `--max-txs-seen` (`MAX_TXS_SEEN`, default 25)
  entries at a time, confirmed entries first and then mempool ones. It was returned whole.
  Scripts with more entries are listed in the new `has_more` field of the waterfalls
  responses, and the following pages are requested with `addresses=<addr>&page=N`, one address
  at a time. `utxo_only` requests fail with HTTP 400 `UtxoOnlyHistoryTooLarge` for such
  scripts, and `/address/:address/txs` returns only the first page. With the defaults the
  largest descriptor response is about 10 MB of JSON (2 paths x 1000 scripts x 25 entries).
  The worst-case memory of the responses being sent, `--max-connections` x
  `--max-descriptor-paths` x 1000 x `--max-txs-seen` x ~200 bytes, is logged at startup:
  about 2 GB with the defaults.
- **Breaking:** invalid requests, such as a malformed descriptor, txid or outpoint, or a wrong
  network, return HTTP 400 instead of 500.
- **Breaking:** the body of `POST /tx` is limited to 1 MiB (HTTP 413) and must be received
  within 30 seconds (HTTP 408).
- The node is checked at startup: wrong credentials or a node on another network are reported
  and stop the process, while a node that is unreachable or warming up is retried.
- `--shared-db-cache-mb` defaults to 128 (was 64), and the cache is now a HyperClockCache.
- `/tx/<txid>/raw` responses have `Cache-Control: public, max-age=31536000, immutable`.
- Building needs Rust 1.88 (was 1.85), see `rust-toolchain.toml`.
- **Breaking:** waterfalls responses are signed only when the request asks for it with
  `sign=true`. Without it, the `X-Content-Signature`, `X-Content-Digest` and
  `X-Server-Address` headers are omitted. Signing hashes the whole response, which is costly
  for large ones, and most clients, like LWK, do not check the signature.
- **Breaking:** new databases hash scripts with SipHash-2-4 and a random 128-bit key, instead
  of FxHash with a random 64-bit salt. The script hash cannot change without reindexing, so
  starting on a database created by a previous release fails: point `--db-dir` to an empty
  directory to reindex with the keyed script hash, or pass `--allow-legacy-script-hash` to keep
  using the existing database. To avoid downtime, index into a new `--db-dir` with a second
  instance while the current one keeps serving, then switch. A new database has format
  version 2, stored in a new `meta` column family: previous releases refuse to open it, so
  a deployment on a new database cannot be rolled back to them. A database of a previous
  release opened with `--allow-legacy-script-hash` keeps its script hash and format version,
  but gains a `reorg` column family: 0.10.0 and earlier refuse to open it afterwards. Back up
  the database before upgrading if you may need to roll back.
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
  Waterfalls talks plain HTTP to the node and has no TLS support.
- `/metrics` responses no longer carry a `Cache-Control` header: it reused the
  `--cache-control-seconds` value meant for blockchain data, which could let a caching proxy
  serve stale metrics to scrapers.
- Block indexing no longer computes every transaction id twice: the txids computed while
  indexing a block are reused to drop its transactions from the mempool view.
- Script derivation runs on tokio's blocking thread pool instead of the async workers, at most
  one derivation per core at a time, so requests deriving many scripts don't delay the other
  requests.

### Deprecated

- `--rpc-user-password` (`RPC_USER_PASSWORD`), which exposes the credentials in the process
  arguments. Use `--rpc-user-password-file`.
- Serving `/metrics` on the public listener. It still happens when `--metrics-listen` is
  not set, with a warning at startup, but a future release will stop doing it by default.
  Set `--metrics-listen` to keep scraping metrics.

### Fixed

- Reorgs of more than one block, or happening after a restart, are rolled back completely. The
  data needed was kept only in memory and only for the last block, so the database could keep
  entries of blocks no longer in the chain. Now it is stored in the database for the recent
  blocks, and a rollback is a single atomic write.
- A process stopped during the initial sync no longer risks losing part of the indexed data:
  the RocksDB write-ahead log is not disabled anymore.
- Custom Elements networks with an asset issuance in the genesis block can be indexed.
- `utxo_only` waterfalls responses no longer include outputs spent by a mempool transaction,
  confirmed or not. A client trusting them as unspent, like LWK 0.20, counted those
  outputs in its balance until the spending transaction confirmed.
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

[Unreleased]: https://github.com/Blockstream/waterfalls/compare/0.13.0...HEAD
[0.13.0]: https://github.com/Blockstream/waterfalls/compare/0.12.0...0.13.0
[0.12.0]: https://github.com/Blockstream/waterfalls/compare/0.11.0...0.12.0
[0.11.0]: https://github.com/Blockstream/waterfalls/compare/0.10.0...0.11.0
