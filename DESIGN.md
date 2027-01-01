# Marrow design

Marrow must decide for itself which chain to follow. It must reject an invalid block even if every connected peer offers it. A second, unmodified node must be able to sync from origin with Marrow as its only peer.

This document defines the target. The [roadmap](ROADMAP.md) defines the proof. **Default** marks an initial implementation choice that can change on evidence. The compatibility and safety requirements do not change with the choice of library.

## Scope and authority

- **Language:** Blood owns the wire codecs, peer management, consensus, ledger rules, transaction pool, storage policy and APIs. A release must not start another node, delegate ledger validation or link a Haskell runtime. The test lab can run Haskell tools.
- **Reference:** pin the applicable [cardano-node](https://github.com/IntersectMBO/cardano-node) build and its network, consensus, ledger and Plutus dependencies. Use its behavior on the target network to decide compatibility. Investigate any conflict with the specification before release. Keep a small reproducer for each difference.
- **Second control:** use [Dingo](https://github.com/blinklabs-io/dingo/tree/v0.103.3) for operator compatibility and performance comparisons. Adopt its [separation of observations, chain choice and ledger state](https://github.com/blinklabs-io/dingo/blob/v0.103.3/ARCHITECTURE.md). Do not copy a verdict because two nodes agree.
- **Roles:** release the relay first. Add the built-in APIs as options in the same distribution. Allow a dedicated Marrow instance to serve them. Qualify block production separately. A relay needs no signing material.

## Network profiles

These are starting inputs, not a claim about the current tip. Links identify the source of the profile. The node column names the configuration family to reproduce, not a requirement that every peer run that version. Slot counts below are **Shelley-era** values. All six use one-second Shelley slots.

| Profile | Node | Network magic | Epoch slots | Initial peer policy |
| --- | --- | ---: | ---: | --- |
| [Vector testnet](https://github.com/Apex-Fusion/vector-docker/tree/de7a1061fa7a914cd39577228327a0a81d5abd17/public-testnet/node-10.4.1/config/node) | 10.4.1 | 764824073 | 86,400 | Legacy `Producers`, Praos mode |
| [Vector mainnet](https://github.com/Apex-Fusion/vector-mainnet-docker/tree/52c68ac14efe806080c8c64134264fcd2d039adb/mainnet/node-10.5.3/config/node) | 10.5.3 | 764824073 | 86,400 | Legacy `Producers`, Praos mode |
| [Prime testnet](https://github.com/Apex-Fusion/prime-docker/tree/d915b298b4225d5e8b85869e25fdb8ffe3fcfd9e/testnet/node-10.1.4/config/node) | 10.1.4 | 3311 | 432,000 | P2P roots |
| [Prime mainnet](https://github.com/Apex-Fusion/prime-mainnet-docker/tree/3e1cf01f5bf8452772e3249ad99181b2c153c730/mainnet/node-10.1.4/config/node) | 10.1.4 | 764824073 | 432,000 | P2P roots |
| [Cardano preprod](https://book.play.dev.cardano.org/env-preprod.html) | 11.2.4 | 1 | 432,000 | P2P, Genesis mode |
| [Cardano mainnet](https://book.play.dev.cardano.org/env-mainnet.html) | 11.2.4 | 764824073 | 432,000 | P2P, Genesis mode |

**Network magic is not a chain identifier.** Cardano mainnet, Prime mainnet and both Vector networks also share the `Mainnet` address network ID. Do not select a profile from a `--mainnet` flag, address prefix, directory name or handshake alone.

1. Bind a profile name to a reviewed manifest of genesis files, expected digests, network magic, protocol settings and hard-fork overrides. Use the reference hashing method for each file. Preserve the original bytes. A supplied name and supplied files must agree. In a launch mode with no name, require one unambiguous manifest match.
2. Record the chain identity and storage schema in the database. Refuse a mismatched open or import. Do not include peer addresses or other mutable operating settings in the identity: `ConsensusMode` is such a setting, which the configuration chooses with `PraosMode` as the default. Require an explicit upgrade for a new era definition.
3. Check the peer's magic and negotiate the wire protocol. Require the expected origin, history and valid successor rules. A successful handshake does not prove that two peers are on the same chain.
4. Keep node release, wire versions, header version, enacted protocol version, ledger era, script language and cost model distinct. Derive the current rules from genesis plus validated transitions, not the newest file present.

Keep these regression cases in the first fixture set:

- **Vector:** the [genesis newline repair](https://github.com/Apex-Fusion/vector-mainnet-docker/pull/1) changed the initial Shelley nonce. The old YAML and file agreed with each other, but not with the chain. Test this separately from the [header-version rule](https://github.com/blinklabs-io/dingo/pull/8168). Use the verified profile, not a global relaxation of Cardano rules.
- **Prime testnet:** the configuration selects Shelley through Babbage at epoch zero. Test [initial stake snapshots and rewards](https://github.com/blinklabs-io/dingo/pull/7794). Zero-length eras still affect the era history returned to clients.
- **Prime mainnet:** test [the early header versions](https://github.com/blinklabs-io/dingo/pull/3560) and [two transitions at one boundary](https://github.com/blinklabs-io/dingo/pull/3266). Derive slot time from the era history. Byron slots here are not Vector's one-second Byron slots.
- **Cardano:** cover Byron epoch boundary blocks and each transition through the era active at release. Do not import preview-only features by choosing the largest tag. Check the declared minimum node version before using a configuration envelope.

Freeze reference artifacts by commit or digest for each test run. Keep historical inputs when refreshing profiles. Before a release, capture a new reference point, enacted rules, supported clients and peer offers on every target. A new active era on any target becomes a release requirement.

## State ownership

```mermaid
flowchart TD
    Peers[Peer sessions] -->|headers| Choice[Candidate chains]
    Choice --> Fetch[Block fetch]
    Fetch --> Verify[Parallel checks]
    Verify --> Ledger[Ordered ledger transitions]
    Ledger -->|durable batch| Store[Validated chain and state]
    Store -->|point and view| Choice
    Store --> Serve[Peer and local readers]
    Store --> Pool[Mempool]
    Store -->|apply or rollback| Index[Optional history index]
    Store --> API[Optional data APIs]
    Index --> API
    API -->|submit| Pool
```

**Default:** one Blood workspace and one node executable. Keep the following responsibilities in separate packages. Use explicit effects for clocks, sockets, files and native services. Keep protocol transitions deterministic so tests can supply a clock and an ordered stream of events.

| Package group | Responsibility | Must not do |
| --- | --- | --- |
| `config`, `node` | Resolve launch mode, profile and limits. Own startup, readiness and shutdown. | Guess a network or silently discard an unsupported setting. |
| `codec`, `network` | Preserve bytes, drive typed protocol states and manage bounded peer sessions. | Promote an advertised tip to a validated point. |
| `consensus` | Track peer fragments, validate headers, rank candidates and request missing bodies. | Change the public tip before the ledger accepts the block. |
| `ledger`, `scripts` | Apply era rules, form script inputs, compute state changes and undo records. | Ask an index or a remote node whether a transaction is valid. |
| `store` | Keep block bytes, durable ledger state, chain mapping, snapshots and rollback records. | Expose a partially applied block or choose a fork. |
| `mempool`, `local` | Admit pending transactions, serve point-bound queries and publish valid inventory. | Treat admission as confirmation. |
| `index`, `api` | Derive history and expose versioned data contracts. | Hold the ledger writer while serving a request. |
| `forge`, `signer` | Later: build candidates and authorize one signing operation at a time. | Enable signing in relay mode or expose secrets to API workers. |

## Peer and client protocols

Follow the [Ouroboros network specification](https://ouroboros-network.cardano.intersectmbo.org/pdfs/network-spec/network-spec.pdf) and the release-specific codecs. The client and server sides must agree about which side can send next, pipeline depth, time limits and message size. Bound memory before allocation. Parse split and combined messages. A mux segment is not necessarily one complete CBOR value.

| Boundary | Required behavior |
| --- | --- |
| Both | Mux and handshake, version query, version-data negotiation, clean refusal, bounded queues and shutdown |
| Node-to-node over TCP | ChainSync headers, BlockFetch ranges, TxSubmission2 inventory and bodies, KeepAlive, negotiated PeerSharing, incoming and outgoing sessions |
| Node-to-client over a local socket | Full-block ChainSync, LocalStateQuery at an acquired point, LocalTxSubmission with ledger errors, LocalTxMonitor with a stable mempool snapshot |

Choose only a common version with a supported payload and query set. For example, the [11.2.4 version map](https://github.com/IntersectMBO/ouroboros-consensus/blob/88ae3dbc203891130b77247d9efd0f5606da1533/ouroboros-consensus-cardano/src/ouroboros-consensus-cardano/Ouroboros/Consensus/Cardano/Node.hs#L318-L349) releases peer versions 14 and 15 and local version 23. The [node release](https://github.com/IntersectMBO/cardano-node/releases/tag/11.2.4) removed older local versions. Do not use that set for older Apex clients. Pin actual offers, accepted version data and [query encodings](https://ouroboros-consensus.cardano.intersectmbo.org/docs/explanations/queries) per client. Never advertise an experimental dialect as a released one.

**Origin replay and bootstrap trust are different.** Always validate from origin for v1.0. Apply the profile's rules for finding the right history. Honor configured static peers on Vector. Implement root groups, ledger peers, discovery, churn and bootstrap policy where required. In [Genesis mode](https://ouroboros-consensus.cardano.intersectmbo.org/docs/references/miscellaneous/genesis_design/), implement the reference candidate-density checks, limits on eagerness and patience, and synchronization transitions. Test disagreement and loss of the honest upstream. Never fall back to a weaker mode when progress stops.

## Selection and validation

A chain point is origin or a slot and block hash. A slot or height alone does not identify a block. Track observed peer heads, candidate fragments, downloaded bodies, the committed ledger point and the immutable boundary separately.

1. Find a common point. Keep each peer's fragment and outstanding requests. Check era, parent, time, issuer, operational certificate, VRF, KES and other header rules against the correct branch and forecast. Defer a check if the required ledger view is not available. Do not confuse this with an invalid header.
2. Compare candidates with the reference rules for the era and mode. Include the [Praos tie breakers](https://github.com/IntersectMBO/ouroboros-consensus/blob/88ae3dbc203891130b77247d9efd0f5606da1533/ouroboros-consensus-protocol/src/ouroboros-consensus-protocol/Ouroboros/Consensus/Protocol/Praos/Common.hs#L124-L211). Keep a better pending candidate when a slower one finishes. Reconsider every affected peer on commit, rollback or fetch completion.
3. Fetch missing ranges. **Default:** pipeline by bytes, not just block count. Allow out-of-order fetch and independent checks. Bind results to the parent, rule version and relevant ledger view. Discard stale results, not the candidate. Use smaller batches and prioritize propagation near the tip.
4. Apply the ledger in order from the intersection. Tick slots and epochs, translate hard forks, check bodies, witnesses, fees, inputs, values, scripts and limits. Update UTxOs, rewards, pools, delegation, stake snapshots, nonces, deposits, treasury, reserves, governance and parameters. Check the script validity flag and collateral rules. A phase-2 failure can have valid on-chain collateral effects. At the tip, make the reward update of an epoch in short turns between the blocks, before the block that needs it, as the reference spreads it over later blocks. Before protocol 7 it depends on the accounts at that block and cannot start earlier.
5. Commit only a preferred, validated branch. On a switch, undo the abandoned branch to the intersection, including epoch state, and apply the replacement. Never cross the immutable boundary. Publish a rollback before replacement events. An invalid body leaves the previous valid branch available.

A block without a verdict is not invalid. The ledger gives no verdict when its own check fails: an evaluator fault, an interrupted or unsupported evaluation, or an internal error. So is an epoch computation that has no defined result. Do not adopt the block and do not disconnect its peer. Adopt the blocks before it and keep that tip. Select no chain past the block, except a branch with another block after it; try it again after a restart. Write one error line with the block point and the reason, at most once a minute. Set the gauge `block_without_verdict` to one and report not ready with the same word. The APIs answer from the held tip. A better branch without the block wins as usual. A fault of the own database still ends the node.

Near the tip, pass a new block on before its validation, with the [diffusion pipelining](https://github.com/IntersectMBO/ouroboros-consensus/blob/88ae3dbc203891130b77247d9efd0f5606da1533/ouroboros-consensus/src/ouroboros-consensus/Ouroboros/Consensus/Block/SupportsDiffusionPipelining.hs) of `cardano-node`. When a candidate is one block on the selected tip, its header passed the header checks, its body matches that header and the trap rule allows it, send the header to the node-to-node peers that wait at the tip, with the selected tip. Serve the block by BlockFetch. Node-to-client never sees it. If the node does not adopt it, roll these peers back to the selected tip and record a trap. After a trap, send early only a higher block number, or at the same number a new pair of issuer key and operational certificate counter. Never send a Byron block early; a refused one closes its sender. Thus a peer gets early only blocks with a checked header and its body, and only a limited number of them can fail. In the other direction, remember a block that the ledger refused until the immutable boundary passes it. Take and fetch no chain through it from any peer. Keep the peer that sent it when its chain has no block after it and the same trap rule for this peer allowed the early announcement. Close a peer whose chain has a block after it. A body that does not match its header, or a damaged one, is a fault of the sender and refuses no block.

A transaction enters through a peer, the local socket or a built-in API. Use one admission path and the era of the acquired ledger. Resolve pending dependencies and conflicts. Bound bytes and work. Before admitting, check whether the view changed. Revalidate on a relevant change, expiry, new block or rollback. In `run` mode, leave transactions from removed blocks out of the pool, as `cardano-node` does. In `serve` mode, follow [Dingo](https://github.com/blinklabs-io/dingo/blob/v0.103.3/mempool/mempool.go#L1996-L2046): rebuild the pending list first. Then reconsider eligible transactions from removed blocks in block order. Announce only valid inventory. Never acknowledge a local submit as block inclusion.

## Durable state and fast reads

**Default:** append the bytes of blocks and undo records to segment files. Keep state, indexes and the places of the segments in RocksDB through its [C interface](https://github.com/facebook/rocksdb/blob/v8.9.1/include/rocksdb/c.h). Keep the two restart checkpoints in files of their own. These files make one database: format version 3. Use one writer for the canonical mapping and ledger. Keep enough reversible state for the profile's rollback window. Store all validated canonical block bytes so a new peer can sync from origin. Do not require an API index for that operation.

- Make segment bytes durable before committing references to them. Atomically commit the chain mapping, ledger changes, undo data, event sequence and applied point. Use a synchronized write-ahead log. Group writes during bulk sync only if the same recovery rules hold.
- In the relay loop a commit runs on one worker thread, so that the loop does not wait for the disk: the worker reads the old values that the undo records need, the loop builds the batch from them, and the worker appends to the segment files, syncs them and writes the batch. The rows of the data API index at the tip go through the worker of its store, too, without a sync. A validated block goes to peers and local clients before it is durable, as the reference node does with its volatile database, which it does not sync. A crash can lose only blocks whose commit is in flight or waits for it, and never a part of a commit. Rollbacks, ledger views, whole-state queries, checkpoints and the indexes wait for the commit first. One commit runs at a time and the blocks that arrive meanwhile form the next one. Chain selection takes no more blocks while 16 blocks or 16 MiB wait. A failed commit ends the node. The log reports a committed block once it is durable.
- Write the two restart checkpoints in turn, each into its own file, so that compaction does not rewrite their bytes. Remove a header durably before its file changes. Publish the new header only once the file is durable. A restart loads the newest checkpoint below the rollback window, and a rollback removes the headers of the blocks that it removes. A thread of the store writes and syncs the checkpoint files, so that neither the loop nor a commit waits for them, and in the relay loop another one reads the pages of outputs of a checkpoint ahead; the commit worker writes the headers between commits. The loop builds a checkpoint in turns of a few milliseconds, once the blocks of its tip are durable, and waits with it while 4 MiB wait for that thread. While it reads the ledger, transactions wait and a bulk sync takes no blocks. A new block at the tip ends this first part, and a later block starts the checkpoint again. A write of the file that the disk refuses ends only that checkpoint, with one log line.
- On restart, check profile and schema, recover to the last complete point and reconcile unreferenced tails. Never guess missing content. If a committed reference is corrupt, stop serving and require verified recovery. Test power loss separately from process termination.
- A clean stop leaves a synced mark after the last commit. The first commit after that removes it in its own batch, so a start that stops before a commit keeps it. With the mark, recovery trusts the blocks below its checkpoint and the index, as the reference node does. Without it, recovery checks all of them.
- Stage branch changes privately. For a change too large for a single batch, write a separate generation and switch its root atomically. Keep the previous generation until its readers finish. A failed switch cannot publish a partial ledger.
- Bind each read to one snapshot and its actual point. Use bounded lifetimes and admission limits. A rollback must not mix data from two branches in one answer. Return the specified failure if a requested point is unavailable. Do not silently substitute the latest point.
- The pins of past points read one shared index of the undo records, one for all of them. The node builds it in steps of at most a few milliseconds of each loop turn, while the client that asked waits. A build serves every later pin it reaches, and the byte limit counts it once.
- A whole-state answer of the node socket copies no ledger at the committed tip. It ends the pending transactions, takes in parts what blocks and transactions change, while both wait (a few hundred milliseconds at mainnet size), and writes the rest over many turns from what stays until the next epoch boundary. An older point of the current chain takes a private copy without the outputs. The rewards provenance reads only what is constant within an epoch, so it copies only for another epoch.
- Feed optional indexes from the durable, ordered change stream. Store the index cursor with its effects. Make replay idempotent. Undo removed blocks before indexing their successors. If the cursor falls outside retained changes, rebuild from validated history. Never let an index decide consensus or stall block propagation. A failed index, also one that does not open, stops alone: its API answers 503 and refers to the node log, the node writes one line with the reason and counts the stop, and a restart tries again.
- Track freshness per API. If an index cannot answer at the required point, report that condition instead of returning stale data as current. Keep separate limits for cheap lookups, historical scans, script evaluation and whole-set reads. Decode once where possible. Measure copies and allocations before adding caches.

## Native boundaries

**Default:** start with [Blood 0.0.26](https://github.com/anomalyco/blood/releases/tag/v0.0.26). Pin `toolchain` in `workspace.blood`, commit the package lock, and pin the compiler archive, Clang, target CPU, system libraries and native dependencies separately. Check toolchain overrides. Test both the optimized artifact and native bindings after upgrades. Run deterministic state-machine and property tests in addition to native I/O tests.

Blood is pre-alpha. The [security policy](https://github.com/anomalyco/blood/blob/v0.0.26/.github/SECURITY.md) identifies ownership gaps and unaudited crypto and TLS. Do not use those implementations for production. Use reviewed native primitives and a mature TLS endpoint. Restrict [foreign calls](https://github.com/anomalyco/blood/blob/v0.0.26/docs/guide/ffi.md) to named symbols and small adapters with explicit lengths, ownership and cleanup. A foreign library must not retain a borrowed Blood buffer. Bound blocking work separately from I/O. [Cancellation is cooperative](https://github.com/anomalyco/blood/blob/v0.0.26/std/tasks.blood#L11-L19).

These are **candidates to prove**, not approved dependencies:

| Need | First candidate and decision test |
| --- | --- |
| Header checks | Use the [reference protocol choices](https://github.com/IntersectMBO/cardano-ledger/blob/526942ec923cff341ade0560740e5f2834e582ee/libs/cardano-protocol/src/Cardano/Protocol/Crypto.hs#L43-L48). Check Ed25519, BLAKE2b and the [Cardano draft-03 VRF interface](https://github.com/IntersectMBO/libsodium/blob/dbb48cce5429cb6585c9034f002568964f1ce567/src/libsodium/include/sodium/crypto_vrf_ietfdraft03.h) against accepted and rejected reference vectors. Ordinary libsodium alone is insufficient for that VRF. |
| KES | Test a small native binding to [non-compact Sum6KES](https://github.com/input-output-hk/kes/tree/57d2f944ae87bc9d9281521f910caf3bf4976a68). The Rust library reports no audit and a different secret-key representation. A successful verification test does not approve it for signing. Require separate format, rotation and independent review evidence. |
| Plutus | Start with [Plutigo v0.13.5](https://github.com/blinklabs-io/plutigo/blob/v0.13.5/docs/consumer-guide.md), the version in [Dingo's manifest](https://github.com/blinklabs-io/dingo/blob/v0.103.3/go.mod). Prove a narrow native adapter. Measure the extra runtime, scheduling and call overhead. Do not import another node's ledger. |
| Database | Prove consistent snapshots, atomic writes, rollback, compaction under load and recovery with the candidate store. Benchmark a representative replay before fixing the on-disk schema. |

Blood builds the script context from the transaction, resolved outputs, era and time rules. Pass the active language, protocol major, cost model, script bytes, arguments and **each redeemer's declared budget**. Compare success, failure class, CPU and memory with [restricted evaluation](https://github.com/IntersectMBO/plutus/blob/261766ad1d582bce8c86bad1af7a3b0e5355b21c/plutus-ledger-api/src/PlutusLedgerApi/Common/Eval.hs#L247-L306). Transaction cost estimation is not validation. Missing models must not select defaults. An interrupted or failed engine is a local fault, not proof of an invalid script.

The evaluator is Plutigo with the patch `native/plutus/plutigo.patch`. The patch gives it the order in which the reference checks and charges the arguments of a builtin, the Ed25519 rule of PlutusV1 and V2 before protocol version 9, and faster operations on byte strings and Values. The library checks ECDSA and Schnorr signatures with libsecp256k1 and hashes to G2 with blst, in the versions that the reference node uses. The build pins and checks both sources. [One test](tests/plutus_builtins.py) compares each builtin at the edges of its arguments with the official evaluators of the three releases.

The scripts of a pending transaction run in the loop for about 10 ms at most. Slower ones run on two worker threads, and so do those of a transaction with more than 64 KiB to decode. The transaction keeps its place in the queue meanwhile. The library keeps the verdicts of the last batches by the digest of all their inputs. A block that brings a transaction whose scripts already ran here takes these verdicts. The library also keeps the decoded programs of scripts that run more than once, at most 64 MiB. It limits the memory of its Go runtime to 1280 MiB. The variables `GOGC` and `GOMEMLIMIT` override its settings.

The scripts of a block run on up to eight worker threads, while the ledger goes on with the verdicts that the block states. The node stores and offers a block only when all verdicts agree with it. After a difference, the ledger undoes these blocks and runs each script in its turn, which gives the exact refusal.

## Operator contract

Supply one Linux x86-64 build with distinct invocation modes. Preserve each supported entrypoint, argument meaning and precedence. An existing service must not need a new translation script. Use the command, executable name or image entrypoint to select the mode, not guesses about YAML. Identify the program as Marrow in version output. Name the source commit in each artifact and in the version output. The same commit and the same system packages give the same bytes. The build needs x86-64-v3, glibc 2.38 and `GLIBCXX_3.4.32`, or later versions.

| Contract | `cardano-node` mode | Dingo mode |
| --- | --- | --- |
| Launch | `run`, reference flags and image `CARDANO_*` variables | `serve` and supported bare serve invocation, CLI over environment over YAML over defaults |
| Configuration | `--config` selects the node config. Accept the pinned flat and envelope formats. | `--config` selects Dingo YAML. `--cardano-config` selects the node config. Support named networks and the relevant `CARDANO_*` and `DINGO_*` settings. |
| Paths and listeners | `--database-path`, `--socket-path`, `--topology`, `--host-addr`, `--port` | `--data-dir`, `--socket-path`, `--topology`, `--bind-addr`, `--port`, configured private listener and storage mode |
| Monitoring | Match the tested trace and Prometheus names, units, labels and launch probes. | Match [metrics, liveness and readiness](https://github.com/blinklabs-io/dingo/blob/v0.103.3/dingo.yaml.example#L309-L347). Distinguish node health from API health. |

Test the actual binary and container. Preserve the selected working directory, path resolution, user and group access, socket permissions, environment overrides, signal handling, exit status and required probe utilities. Reject a wrong profile, a request to skip mandatory checks or an unsupported active role. List incompatible settings before opening the data directory. Never silently start a relay when the operator requested a producer.

- **Apex fixtures:** the [Prime mainnet](https://github.com/Apex-Fusion/prime-mainnet-docker/blob/3e1cf01f5bf8452772e3249ad99181b2c153c730/mainnet/node-10.1.4/docker-compose-core.yml), [Prime testnet](https://github.com/Apex-Fusion/prime-docker/blob/d915b298b4225d5e8b85869e25fdb8ffe3fcfd9e/testnet/node-10.1.4/docker-compose-core.yml), [Vector mainnet](https://github.com/Apex-Fusion/vector-mainnet-docker/blob/52c68ac14efe806080c8c64134264fcd2d039adb/mainnet/node-10.5.3/docker-compose.yml) and [Vector testnet](https://github.com/Apex-Fusion/vector-docker/blob/de7a1061fa7a914cd39577228327a0a81d5abd17/public-testnet/node-10.4.1/docker-compose.yml) service definitions use `/config`, `/data/db` and `/ipc/node.socket`. Prime uses port 5521; Vector uses 5520. Exercise the loopback HTTP probe on 12788 where the service calls it. Vector mainnet uses a start dependency instead.
- **Dingo fixtures:** the [v0.103.3 image](https://github.com/blinklabs-io/dingo/blob/v0.103.3/Dockerfile#L93-L142) uses `/ipc/dingo.socket` and probes `/health` on 12799 by default. An initial sync can be live but not ready. Check `/readyz` separately. Pin a relay configuration for each supported network. An API-enabled configuration needs the matching API stage.
- **Clients:** test the external `cardano-cli` and Ogmios binaries for each launch fixture. Begin with the Apex Compose versions. Establish their actual working query sets against the reference first. For Cardano 11.2.x, use the [Intersect compatibility guidance](https://github.com/IntersectMBO/ogmios/releases/tag/v6.16.0) for external Ogmios 6.15.0. This is separate from the later [built-in v7 contract](https://github.com/CardanoSolutions/ogmios/releases/tag/v7.0.0). Do not bundle Haskell tools in the release.
- **Migration:** keep the old database offline and unchanged. Mount a fresh volume at the same path. Start from origin or read compatible immutable history from a separate read-only copy. Validate it and fetch the remainder from peers. No shared mutable store, in-place conversion or destructive downgrade. Restore the old image with its original volume for rollback.

The v1.0 claim covers the tested relay services, not every command, optional plugin, monitoring extension or sidecar. The [README](README.md#differences-from-the-stock-nodes) publishes the exceptions. An unchanged path alone is not client compatibility. Do not claim db-sync compatibility until a separate genesis, rollback and restart run passes.

## Observability and operating limits

Export separate observed, downloaded, validated, immutable and indexed points. Measure peer counts and churn, chain switches, sync stalls, rollback depth, fetch queues, validation time, commit latency, disk space, snapshot age, mempool pressure, query latency and index lag. Preserve the tested upstream monitoring contracts; put additional measures in a Marrow namespace.

Alert on peer isolation, a growing tip gap, clock error, failed durable writes, stalled workers, exhausted space or a disagreement at a stable point. Stop readiness on an unusable ledger. Remove a lagging history endpoint from service without blocking the relay. Bound logs and queues. Never log secrets. Test cold start, orderly shutdown, forced restart and recovery with clients attached.

## Producer safety

Production is not a v1.0 mode. Keep the producer private and behind independent relays. Disable public data APIs and peer advertisement on it. The first qualification target is Vector.

- Calculate the leader decision from the correct stake snapshot, nonce, slot and era. Build from a pinned parent and a revalidated mempool. Check size, execution limits and deadline. Validate a candidate locally before release. Discard stale work.
- Preserve the supported producer flags, credential formats, operational certificates and rotation tools. The launcher starts a separate local signer with exclusive key access. The node process cannot read the hot key files. Keep cold keys offline. The existing [KES Agent](https://github.com/IntersectMBO/kes-agent/tree/kes-agent-1.4.0.0) transfers hot keys; it is not a sign-only interface. If supported, terminate that protocol inside the signer.
- Bind signer requests to network, pool, role, period and slot. Persist signing intent before releasing a signature. Refuse a conflicting request after a crash or retry. Do not roll signing history back with the ledger. Fail closed on uncertain state, clock, certificate validity or ownership.
- Require exclusive authority across machines, not just a process lock. Prove the old signer cannot act before failover or return to the stock producer. Reconcile the last authorized slot and current key period first. On uncertainty, miss a slot rather than sign twice.

The [rollout gates](ROADMAP.md#deployment-is-a-separate-decision) require separate operator approval. A successful test or a published release never starts a production signer.
