# Marrow

Marrow is an independent [Cardano node](https://github.com/IntersectMBO/cardano-node) project in [Blood](https://blood-lang.org/). Its first goal is a fully validating relay. The first intended deployment is on Apex Fusion Vector mainnet.

**Experimental.** Marrow can validate and relay blocks, serve local clients and relay transactions. It passed [fixed-history and private network checks](ROADMAP.md#relay-and-client-checks). These checks do not establish production safety. Do not give it live traffic, funds or credentials.

## Build and test

Use Ubuntu 24.04 on an x86-64-v3 CPU. Install the standard build tools, Git, curl, Python 3.12, `dpkg-deb`, `xz`, `zstd`, `iproute2` and `util-linux`. The isolated checks need unprivileged user and network namespaces. If the host does not permit them, use an isolated build host. Do not weaken the host policy.

```sh
make fetch                 # download and check pinned build and network inputs
make build                 # build .build/bin/marrow offline
make m0                    # run native checks, recovery tests and clean runtime checks
make m1                    # check six configurations and replay protocol traces
make check                 # check and test the workspace
make signer                # build the test signer for private networks, not part of a release
make image                 # build and check the Linux bundle and both OCI entrypoints
source "$HOME/.cache/marrow/m0/env"
export LD_LIBRARY_PATH="$PWD/pkg/plutus/lib:$LD_LIBRARY_PATH"
.build/bin/marrow check-config --network vector-testnet
.build/bin/marrow ping 127.0.0.1:3001 764824073
```

The example needs a local peer on port 3001. The last argument is the network magic, not a unique chain ID. The reply gives the negotiated version, KeepAlive time in microseconds and the peer's advertised tip. It does not prove chain validity.

Use `--network` with one of the [six profile names](DESIGN.md#network-profiles). Alternatively, supply a node `--config` file. If you specify both, they must agree. The build reads the network pins from this workspace, not from your current directory.

For a private chain that starts in Conway, the Alonzo genesis can use either spelling of the execution prices (`priceMemory` and `priceSteps`, or `prMem` and `prSteps`). The same applies to the limits (`memory` and `steps`, or `exUnitsMem` and `exUnitsSteps`). Marrow accepts initial DReps and delegations. Register the stake credentials and pools first. Marrow refuses initial delegations that name unknown accounts or pools, even when a stock node starts with them.

## Run a private relay

Use a reviewed configuration and a topology that names only private test peers. Run one of these commands, not both. Give each database a new directory. Use different paths for the node socket and the database.

```sh
node=.build/bin/marrow
"$node" run --config "$NODE_CONFIG" --topology "$TOPOLOGY" \
  --database-path "$DB" --socket-path "$SOCKET" --host-addr 127.0.0.1 --port 5520
"$node" serve --config fixtures/operator/relay-vector-testnet.yaml \
  --cardano-config "$NODE_CONFIG" --topology "$TOPOLOGY" \
  --data-dir "$DB" --socket-path "$SOCKET" --bind-addr 127.0.0.1 --port 5520
```

The second example uses the Vector testnet profile. `serve` uses Dingo launch settings. It does not run Dingo. A request for a producer or an unavailable API stops the launch.

The launch mode also selects the rollback policy. `run` checks pending transactions again. It does not submit the contents of removed blocks. `serve` first checks the pending list. It then tries transactions from removed blocks in their original order. A local acceptance is not a confirmation.

In `serve` mode, `plugins.mempool.config.evictionWatermark` and `rejectionWatermark` are fractions of the retained byte limit. Above the eviction threshold, the relay removes the oldest transactions and any invalid dependents. Above an explicit rejection threshold, it refuses a new submission immediately. With no rejection threshold, a full pool waits for space.

In `serve` mode, `localStateQueryViewMaxLifetime` limits each database view. The default is five minutes. A later query can reopen the same block only while it is available. The node never substitutes its current tip. At origin or after the block leaves the acquisition window, use an explicit reacquisition instead.

In `serve` mode, `--active-peers-topology-quota`, `--active-peers-gossip-quota` and `--active-peers-ledger-quota` limit active peers by source. Zero selects the Dingo default of 20 per source. A negative value removes that source limit. Local and bootstrap roots count toward the topology limit, but only public roots lose their active slot to enforce it. Keep the ledger limit high enough for the Genesis peer minimum.

Marrow saves local checkpoints after it validates and commits blocks. On restart it loads the newest checkpoint below the rollback window. It applies the later blocks again, without signature checks or scripts. After a clean stop it trusts the older blocks and the index, so a full chain is ready in seconds. After any other stop it first checks the stored blocks up to the checkpoint and compares the index with the ledger. On a full chain that takes minutes. Without a checkpoint it starts from genesis. Use `run --validate-db` to validate every block in full. Do not import a checkpoint from another node.

The database folder holds block segments (`blocks-NNNNNN.seg`), rollback segments (`undo-NNNNNN.seg`), the two restart checkpoints (`checkpoint-0.dat`, `checkpoint-1.dat`) and RocksDB files with the state, the indexes, the places of the segments and the headers of the checkpoints. The files belong together. Stop the node before you copy the folder, and copy all of it. This is format version 3. Marrow refuses a database of version 1 or 2 with `unsupported schema version`: give it a new folder.

Use the same node release and network profile on restart. The development database records the validation rules and the index format. `ledger/9` stores live votes and frozen proposals in pages. A database from an earlier build can have an incompatible index or older withdrawal rules. Keep the old directory and replay the original blocks into a new directory. Neither `--resume` nor `--validate-db` converts a database.

Health checks can run before the ledger is ready. Peer and node socket listeners open only after the ledger and its query records agree. `SIGHUP` reloads the topology. `SIGINT` and `SIGTERM` stop the relay.

Use the `marrow_` metrics on the configured Prometheus listener to check sync:

- During recovery, compare `marrow_recovery_height` with `marrow_recovery_target`. The stored count is not a ready tip.
- After recovery, compare `marrow_validated_slot` with `marrow_indexed_slot`. The local query index and the ledger advance together. Neither slot exists at origin.
- With Blockfrost on, check `marrow_blockfrost_current` as well. It is `1` only when the history and the relay agree on the block. A zero `marrow_blockfrost_gap_slots` alone does not show this. Two branches can have different blocks at the same slot.
- With a data API on, `marrow_api_seconds_total` counts elapsed time in API work, including I/O. `marrow_blockfrost_catchup_seconds_total` counts the part used to update a lagging history. `marrow_api_max_turn_seconds` is the longest API turn. It is not the response time of a client.
- Check `marrow_api_queued_bytes` for waiting requests. `marrow_ogmios_readers` and `marrow_blockfrost_readers` count active scans separately.
- If `marrow_tip_gap_slots` increases, check `marrow_sync_peers`, `marrow_sync_idle_milliseconds` and the rate of `marrow_sync_departures_total`. An idle relay at the tip is normal. If `marrow_tip_ahead_slots` is positive, check the local clock.
- `marrow_max_validation_seconds`, `marrow_max_commit_seconds` and `marrow_deepest_rollback_blocks` are the highest values since startup. Times are per batch, not per block.

For an example, scrape each relay as a separate instance of the `marrow` job. Load the [Prometheus rules](fixtures/operator/prometheus.rules.yaml) in the monitoring server, not in the node configuration. Adjust the delays and disk limits for your network and volume. Use `promtool test rules tests/relay_alerts.yaml` to check the examples. If a fatal write error stops the relay, the service alert detects the outage. Check the node log for the cause.

To compare a relay with an independent stock node, use two local Unix sockets. Both nodes must keep the full history and support the native local version of the profile.

```sh
python3 tools/clients/agreement.py --network vector-mainnet \
  --reference "$STOCK_SOCKET" --socket "$SOCKET"
```

The check verifies a recorded block on each chain. It checks the earlier immutable point on the other chain. It then compares small ledger queries at the later immutable point. That point can still be volatile on one node. A match (exit 0) is not a full ledger comparison. A different chain or answer gives exit 1. If the nodes have no shared query window yet, the result is pending (exit 2). A socket or protocol error gives exit 125.

To monitor the result, run the command once a minute with `--textfile DIR/marrow.prom`. Use a separate file for each network in the `node_exporter` textfile directory. The rules distinguish disagreement from a stale file or a prolonged wait. Monitor the exporter separately.

With `serve`, `--shutdown-timeout`, `CARDANO_SHUTDOWN_TIMEOUT` or `shutdownTimeout` sets the total wait for pending network output. Each listener can wait up to one second. The database closes after the listeners. Allow time for that close when you set the supervisor's stop deadline.

For a supervised `run`, pass the read end of an inherited pipe as `--shutdown-ipc FD`. Close the write end to request a clean stop. To stop after sync, use either `--shutdown-on-slot-synced SLOT` or `--shutdown-on-block-synced BLOCK`. The first validated, committed tip at or above the limit triggers the stop. A batch can pass the limit. Origin does not count as block zero.

## Optional data APIs

Use the listeners only in an isolated lab. They have no authentication or TLS. Both can submit transactions. Keep them on loopback. The producer role must not serve them.

| Listener | Additional `run` flags | Additional `serve` flags |
| --- | --- | --- |
| Ogmios | `--ogmios-port 1337` | `--ogmios-port 1337` |
| Blockfrost | `--blockfrost-port 3030` | `--storage-mode api --blockfrost-port 3030` |

Use both sets of flags to start both listeners. Each host defaults to `127.0.0.1`. Set `--ogmios-host` or `--blockfrost-host` to change it. In `serve` mode, `--storage-mode api` alone enables Blockfrost on port 3000. An explicit empty Blockfrost host in the Dingo configuration uses the relay bind address instead of loopback.

In `serve` mode, set `--cors-allowed-origins`, `DINGO_CORS_ALLOWED_ORIGINS` or the YAML list `corsAllowedOrigins` for both APIs. Use exact origins such as `https://app.example`. Use commas between origins in a flag or variable. The default is `*`. An empty list disables CORS headers. Ogmios also accepts WebSocket clients from the same host and port or without an `Origin` header. CORS is not authentication.

```sh
curl -sS http://127.0.0.1:1337/health
curl -sS http://127.0.0.1:1337/ --json '{"jsonrpc":"2.0","method":"queryNetwork/tip","id":1}'
curl -sS http://127.0.0.1:3030/api/v0/blocks/latest
```

Use `ws://127.0.0.1:1337/` for Ogmios chain sync, acquired ledger states and mempool snapshots. An HTTP request has no previous session. Use HTTP/1.1 or WebSocket for a large UTxO result. A closed stream without a complete JSON reply is not a result.

`/health` on the Ogmios port counts sessions and messages as Ogmios 7.0.0 does. Marrow computes the sync value at each request. When the chain stalls, the value falls and the status changes from 200 to 202. Ogmios 7.0.0 keeps the value of the last tip.

Blockfrost builds its history under `blockfrost/` in the Marrow database. It follows the blocks that the relay commits. A new index format starts a separate history and keeps the old one. Allow space for both. The first build can take longer than sync. A history request returns HTTP 503 while the index is behind or on a different branch. The relay can still serve peers. Check the log if the index stops.

Format 5 includes Byron boundary blocks in epoch counts, times and block lists. A boundary block has a hash but no slot or block number in Blockfrost. Before Alonzo, epoch parameters have `cost_models: null` and no `cost_models_raw` field.

Format 6 adds the Calidus key to `/pools/{id}`. Marrow checks the pool signature in CIP-151 metadata (CIP-88 version 2, CIP-8 method). The highest valid nonce wins. `calidus_key` is `null` if the pool has no such registration or revokes its key.

For Blockfrost, a DRep expires when the number of epochs since its last certificate or vote exceeds `drep_activity`. This count includes dormant epochs. Ogmios reports the ledger mandate instead. The DRep delegators list shows current delegations, not past certificates that the ledger no longer applies.

The history includes the initial funds, pool registrations and delegations. Their records have no signed transaction bytes. For epoch 0 the stake lists are empty, even if the network starts with delegated funds. The `/network` route reports the ledger stake.

For `POST /api/v0/utils/txs/evaluate/utxos`, use one value format per output. Marrow accepts `coins` with an `assets` map, `ada.lovelace` with policy maps (Lucid), or `coins` with policy maps (Mesh). Do not mix an `assets` map with policy maps.

The Blockfrost listener can hold four long history reads at once. Another long read can get HTTP 429. Wait for a reader to finish before you try again. A scan reads one snapshot, even if a new block arrives. A later HTTP request, including a request for the next page, can read another point.

These experimental interfaces target [Ogmios v7 and Blockfrost v0](ROADMAP.md#optional-apis-and-block-production). They do not provide the Ogmios dashboard, server-side file dumps, wallet key derivation or hosted services. Use the [contract checker](tools/apilab/contracts.py) to distinguish tested answers from untested routes.

### Governance documents

By default, Marrow returns the URL and hash of an anchor, without its document. The old proposal metadata route needs the document and returns `404` without it. Marrow never fetches an anchor URL.

To supply public documents, add `--governance-documents public.json` to either launch mode with Blockfrost enabled. The path is relative to the working directory. For example, to include one proposal:

```sh
hash=$(b2sum -l 256 proposal.json | cut -d' ' -f1)
jq -n --arg hash "$hash" --rawfile text proposal.json '{($hash): $text}' > public.json
```

The file maps each lowercase BLAKE2b-256 hash to the original UTF-8 JSON text as a string. Include all spaces and line endings. Use at most 512 documents, 32 KiB per document and 1 MiB for the file. Do not use duplicate keys, a NUL in a string or more than 64 levels of nesting. Marrow checks the file before it opens the database. Restart to change the documents.

Only a proposal or DRep with a matching on-chain anchor can return the data. `json_metadata` holds the value. `bytes` holds `\x` followed by the hexadecimal bytes. The hash checks the content, not the author or the truth of a claim.

### Check the APIs

Use `python3 tools/apilab/contracts.py fetch` for the pinned schemas and `python3 tools/apilab/ogmios7.py --fetch` for the comparison server. For the named cost model checks, run `python3 tools/apilab/values.py fetch`. Fetch before you enter the isolated network.

The [reference test](tests/builtin_api.py) uses a stopped copy of the stock database and the [expected values](tools/apilab/values.py) at the same point. The [payment](tools/cluster/api_payments.py), [asset](tools/cluster/api_assets.py) and [governance](tools/cluster/api_epoch.py) tests start private networks. Use `--samples DIR` with a new directory for each test. Keep these directories private. They can contain test transactions.

Use `api_assets.py --large-account` to check assets that span many pages. Use `api_epoch.py --large-registry` to check concurrent DRep reads and cancellation. In a separate run, use `api_epoch.py --documents` to check present and missing documents. Each command needs `--marrow PATH`. The [withdrawal test](tools/cluster/api_withdrawals.py) checks balances against the ledger. For an account that delegates only to a DRep, Marrow returns the ledger reward balance. Ogmios 7.0.0 returns zero in that case.

```sh
python3 tools/apilab/coverage.py --server-binary .build/bin/marrow --require cases --require answers \
  prime="$PRIME" vector="$VECTOR" payments="$PAYMENTS" assets="$ASSETS" \
  governance="$GOVERNANCE" metadata="$CIP68" balances="$LARGE_ACCOUNT" --out matrix.json
```

Use the recording directories for the same binary. Set `GOVERNANCE` to the `--documents` recording and `CIP68` to the `api_assets.py --cip68` recording. `--require cases` checks the named cases, including expected errors. `--require answers` also requires a successful answer on every route. A valid `404` does not meet that requirement. Exit code `2` means incomplete evidence or an input error. Neither check proves ledger agreement or performance.

For a [balance check](tools/apilab/balances.py), set `STOCK` to the directory that `values.py record` wrote. Use `--dump "$STOCK"` instead of `--state "$STOCK"` for a pinned `stock.tsv` and `stock-epoch.json` with detailed rows. These files must come from the reference node.

```sh
python3 tools/apilab/balances.py --state "$STOCK" --out "$CASES"
tools/isolate/isolate.py offline -- python3 tools/apilab/reopen.py \
  --marrow .build/bin/marrow --database "$CLOSED_DB" --work "$WORK" \
  --manifest "$CASES/blockfrost-balances.manifest.json"
```

Use new directories for `CASES` and `WORK`. Stop the node before you copy its database. The [restart test](tools/apilab/reopen.py) copies `CLOSED_DB` into `WORK`. It starts `serve` without a peer and waits for the index. It then starts `run` on the same copy. Both modes must give the expected answers at the same point. Allow space for the copy and the index.

To check every page of epoch stake and live pool delegations, add `--members "$EPOCH"` to `reopen.py`. Use the stock `epoch.py dump --detail` file from the same point. On node 10 profiles, the file can omit delegators with no stake. In that case, use the [reference lab](#reference-lab) at that point to run `python3 tools/apilab/members.py --record "$EPOCH" --out "$COMPLETE"`. Pass the new file to `--members`.

## Follow and replay

Use a private test peer. Use a fresh directory for `DB`. `IMMUTABLE` must point to a stopped copy of the reference node's `immutable` directory, starting at chunk zero.

```sh
node=.build/bin/marrow
"$node" follow --network vector-testnet --peer 127.0.0.1:3001 --database-path "$DB"
"$node" compare "$IMMUTABLE" --network vector-testnet --database-path "$DB"
"$node" replay "$IMMUTABLE" --network vector-testnet
"$node" replay "$IMMUTABLE" --network vector-testnet --utxo > outputs.tsv
```

`follow` stops at the advertised tip. Run it again to resume. `load` takes the same directory argument as `compare` and imports blocks instead of fetching them. `compare` checks every stored point and block byte. **Neither a download nor a match establishes validity.**

`replay` starts with the genesis balances, not the follower database. It checks the blocks in order and stops on a refusal or a local error. Add `--max-blocks N` to `replay`, `load` or `follow` to limit a run. The `--utxo` output is for `tools/state/utxo.py compare`, not a startup snapshot.

Add `--progress` to `replay` to see the current chunk and the number of validated blocks on standard error. With a database, the report separates stored blocks from a batch that still waits for a write. During `--resume`, the first counts describe the archive scan and database recovery. They do not indicate readiness. Standard output still contains only the requested result.

Use `replay "$IMMUTABLE" --network vector-testnet --database-path "$DB"` to prepare a validated relay database. Use the same chain and genesis files at launch. Do not use a `follow`, `load`, `cardano-node` or Dingo database for this. The development store format can change. Keep the original history for a clean replay.

To continue an interrupted import, repeat the same `replay` command with `--resume`. Supply the complete archive from chunk zero and the existing `--database-path`. Marrow checks the original archive bytes and index entries against its recovered history before it adds blocks. It uses only its own immutable local checkpoint. Without one it validates the stored blocks from genesis. `--max-blocks` counts the entire prefix, not only new blocks.

## Reference lab

`make reference` fetches the pinned reference tools. The lab starts a stock peer in a loopback-only network. For Cardano it can download a small pinned prefix. For Vector or Prime, give it a stopped copy of the chain database.

```sh
python3 tools/reference/reference.py --network cardano-preprod \
  -- python3 tests/replay.py .build/bin/marrow --epoch
python3 tools/reference/reference.py --network vector-testnet --source "$CHAIN_DB" \
  -- python3 tests/follow.py .build/bin/marrow
python3 tools/clients/check.py --fetch
python3 tools/reference/reference.py --network vector-testnet --profile-release --source "$CHAIN_DB" \
  -- python3 tests/relay.py .build/bin/marrow --downstream --clients --matrix /tmp/marrow-queries.json
python3 tools/cluster/genesis11.py --marrow .build/bin/marrow
python3 tools/cluster/genesis11.py --marrow .build/bin/marrow --case cli-epoch --operator
python3 tools/cluster/script_fork.py --marrow .build/bin/marrow --protocol 8
python3 tools/cluster/script_after_fork.py --marrow .build/bin/marrow
python3 tools/cluster/clients_flow.py --marrow .build/bin/marrow
python3 tools/cluster/clients_flow.py --marrow .build/bin/marrow --mode serve --ogmios 6.15.0
python3 tools/cluster/clients_flow.py --marrow .build/bin/marrow --reference-spend
python3 tools/cluster/share_follow.py --marrow .build/bin/marrow --role seed --mode serve
python3 tools/cluster/dormancy.py --marrow .build/bin/marrow
python3 tools/cluster/cluster.py --relay marrow --marrow .build/bin/marrow --scenario bad-body
```

The lab copies an immutable prefix and leaves the source unchanged. `--profile-release` selects the exact node release in the profile. Without it the lab uses 10.5.3 for both Vector networks. Add `--node dingo` before `--` to use Dingo as the source peer for a Vector follower check. The private cluster creates disposable identities in memory. No public node participates.

For the [wallet comparison](tools/cluster/cardano_wallet.py), use `--node 11.2.4 --binary "$WALLET"` with the pinned `cardano-wallet` executable from 2026-12-29. The stable 2026-10-07 wallet does not offer local version 23. The [Kupo comparison](tools/cluster/kupo.py) checks both the node socket and built-in Ogmios. It uses stock servers as controls.

```sh
python3 tools/cluster/cardano_wallet.py --marrow .build/bin/marrow --node 11.2.4 --binary "$WALLET"
python3 tools/cluster/kupo.py --fetch
python3 tools/cluster/kupo.py --binary .build/bin/marrow
```

## Check a relay build

Run `python3 tools/release/evidence.py record --out DIR` on each of two Linux build hosts. Use a new output directory on each host. Compare the two records with `python3 tools/release/evidence.py check --build DIR_A --build DIR_B`. Without the test results, this check reports missing evidence.

For a full check, add `--report FILE` for each [two-host sync](tools/sync/bench.py), `--qualification DIR` for each [client test directory](tools/qualification/qualify.py) and `--migration FILE` for each [rollback rehearsal](tools/migration/rehearse.py). Use the packaged build in every case. Each network needs a full sync comparison and both launch modes for the client and migration checks. A passing report does not authorize deployment.

Use the same test revision on both sync hosts and for the release check. The receiver compares the hashes of the test files with those of the source before the run. The release check also checks the hashes of the migration tools. Missing hashes leave a check unproven. A different test revision fails the check.

## Release order

1. **Relay v1.0.** Sync from genesis, select the chain, validate and relay blocks and transactions, and serve local clients. Prove this on Cardano mainnet and preprod, Apex Fusion Prime mainnet and testnet, and Apex Fusion Vector mainnet and testnet.
2. **Built-in data APIs.** Add optional Ogmios v7 and Blockfrost v0 on-chain interfaces. Run them without a separate indexer service or database server.
3. **Block production.** Test forging after relay parity. Qualify Vector first. A relay release never authorizes production signing.

The operator target is a binary or image swap for tested `cardano-node run` and `dingo serve` configurations. Use a **fresh data volume** at the existing mount path. Marrow will not modify either program's database. The v1.0 claim excludes stacks that require certified `cardano-db-sync` support.

## Start here

- [Roadmap and first work items](ROADMAP.md) — what to build, in what order, and how to prove each step.
- [Design and compatibility contract](DESIGN.md) — network profiles, protocol rules, storage, operator interfaces and safety limits.
- [Performance gates](ROADMAP.md#performance-gates) — how to test the 1.5× Vector sync target and the API latency and throughput targets.

The design takes inspiration from [Dingo](https://github.com/blinklabs-io/dingo). Marrow must run without another node or a Haskell runtime. Reference nodes and clients belong in the test lab.

[Apache License 2.0](LICENSE)
