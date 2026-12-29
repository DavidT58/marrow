# Marrow

Marrow is an independent [Cardano node](https://github.com/IntersectMBO/cardano-node) project in [Blood](https://blood-lang.org/). Its first goal is a fully validating relay. The first intended deployment is on Apex Fusion Vector mainnet.

**Experimental.** The [feasibility checks](ROADMAP.md#feasibility-results) pass on Linux x86-64. Marrow can negotiate with a stock peer and read its tip. It is not a validating relay or a block producer. Do not use it with production traffic or credentials.

## Build and test

Use Ubuntu 24.04 on an x86-64-v3 CPU. Install the standard build tools, Git, curl, Python 3.12, `dpkg-deb`, `xz`, `iproute2` and `util-linux`. The isolated checks need unprivileged user and network namespaces. If the host does not permit them, use an isolated build host. Do not weaken the host policy.

```sh
make fetch                 # download and check pinned build and network inputs
make build                 # build .build/bin/marrow offline
make m0                    # run native checks, recovery tests and clean runtime checks
source "$HOME/.cache/marrow/m0/env"
.build/bin/marrow ping 127.0.0.1:3001 764824073
```

The example needs a local peer on port 3001. The last argument is the network magic, not a unique chain ID. The reply gives the negotiated version, KeepAlive time in microseconds and the peer's advertised tip. It does not prove chain validity.

`make reference` also downloads the reference node and CLI releases. With a stopped copy of a Vector testnet chain, run the stock-node test in a loopback-only network:

```sh
python3 tools/reference/reference.py --network vector-testnet --source "$CHAIN_DB" \
  -- python3 tests/peer.py .build/bin/marrow
```

Only the lab uses a reference node. It copies a prefix of the immutable history and leaves the source database unchanged.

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
