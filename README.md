# Marrow

Marrow is a planned, independent [Cardano node](https://github.com/IntersectMBO/cardano-node) in [Blood](https://blood-lang.org/). Its first job is to serve as a fully validating relay. The first intended deployment is on Apex Fusion Vector mainnet.

**Status: design only.** There is no executable, release or benchmark result yet.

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
