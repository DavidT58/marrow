# Marrow

Marrow is an independent [Cardano node](https://github.com/IntersectMBO/cardano-node) project in [Blood](https://blood-lang.org/). Its first goal is a fully validating relay. The first intended deployment is on Apex Fusion Vector mainnet.

**Experimental.** The follower can download, compare and resume block history. The replay tool computes ledger state from genesis. The [test results](ROADMAP.md#feasibility-results) cover fixed prefixes, not complete chains. Marrow is not a production relay or a block producer. Do not give it live traffic or credentials.

## Build and test

Use Ubuntu 24.04 on an x86-64-v3 CPU. Install the standard build tools, Git, curl, Python 3.12, `dpkg-deb`, `xz`, `zstd`, `iproute2` and `util-linux`. The isolated checks need unprivileged user and network namespaces. If the host does not permit them, use an isolated build host. Do not weaken the host policy.

```sh
make fetch                 # download and check pinned build and network inputs
make build                 # build .build/bin/marrow offline
make m0                    # run native checks, recovery tests and clean runtime checks
make m1                    # check six configurations and replay protocol traces
make check                 # check and test the workspace
source "$HOME/.cache/marrow/m0/env"
export LD_LIBRARY_PATH="$PWD/pkg/plutus/lib:$LD_LIBRARY_PATH"
.build/bin/marrow check-config --network vector-testnet
.build/bin/marrow ping 127.0.0.1:3001 764824073
```

The example needs a local peer on port 3001. The last argument is the network magic, not a unique chain ID. The reply gives the negotiated version, KeepAlive time in microseconds and the peer's advertised tip. It does not prove chain validity.

Use `--network` with one of the [six profile names](DESIGN.md#network-profiles). Alternatively, supply a node `--config` file. If you specify both, they must agree. The build reads the network pins from this workspace, not from your current directory.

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

## Reference lab

`make reference` fetches the pinned reference tools. The lab starts a stock peer in a loopback-only network. For Cardano it can download a small pinned prefix. For Vector or Prime, give it a stopped copy of the chain database.

```sh
python3 tools/reference/reference.py --network cardano-preprod \
  -- python3 tests/replay.py .build/bin/marrow
python3 tools/reference/reference.py --network vector-testnet --source "$CHAIN_DB" \
  -- python3 tests/follow.py .build/bin/marrow
```

Add `--node dingo` before `--` to test with Dingo on either Vector network. The lab copies a prefix of the immutable history. It leaves the source unchanged.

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
