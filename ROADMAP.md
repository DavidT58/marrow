# Marrow implementation roadmap

**Current work: M6 relay qualification and A1–A2 API tests.** Both launch modes run on Linux x86-64. The [present results](#present-results) give the evidence for each build. No build has passed all release gates.

The first release is a six-network relay. **No release gate has authorized a deployment.** Do not put the experimental node in a relay pool.

## Build order

| Stage | Deliverable | Required evidence |
| --- | --- | --- |
| M0 | Blood and native library proof | Reproducible inputs, real header and script checks, bounded shutdown and durable restart |
| M1 | Profile loader and byte codecs | Six distinct profiles, exact wire fixtures, correct refusal of wrong inputs |
| M2 | Outbound follower and block store | Cross the first Vector Shelley boundary, stop and resume at the right point |
| M3 | Full ledger replay | Reference results at historical transitions, on invalid inputs and at the fixed tip of every chain |
| M4 | Bidirectional relay and fork choice | Stock downstream sync, competing producers, rollback and recovery under load |
| M5 | Mempool, node socket and operator compatibility | Unmodified clients and launch configurations pass in both modes |
| M6 | Relay v1.0 | All six networks pass correctness, recovery and sync speed gates |
| A1–A2 | Built-in Ogmios and Blockfrost | Endpoint coverage, state agreement and API speed gates |
| P1–P2 | Test forging, then a Vector producer | Independent acceptance, safe key handover and separate production approval |

M0 and M1 can share fixtures. Start the reference runs as soon as the profiles are pinned. Build the replay engine and network follower against the same block input. Join them before testing fork choice. Develop A1 and A2 in parallel with M6. Test unsigned candidate bodies and producer controls in isolation. Keep the relay release independent of both APIs. P2 requires **both** API stages and P1.

## Present results

These results are from 2027-01-01 and 2027-01-02. A 12-character digest names a `bin/marrow`, a short one a commit. Database format 3 keeps blocks and undo records in segment files and the restart checkpoints in files of their own. All results apply to the stated histories, builds and clients only. Unless a row says otherwise, the hosts had other work. Compare times within a row, not across rows.

| Test | Build | Result | Limit |
| --- | --- | --- | --- |
| Functional checks on two hosts | `3f9c8dc` | 145 of 150 passed. Both hosts produced identical Linux and OCI archives. All 12 client checks and 12 migrations passed. | Three checks did not pass. The Cardano mainnet replay and one combined damaged-input comparison did not run. |
| [Delayed replies](tools/multisource/tip.py), [fork choice](tools/forkproof/forkproof.py) and the [protocol 11 mint](tools/cluster/script_after_fork.py) | `2213bab27040` | The revised tests counted all 15 delays on each node. Both six-block fork cases passed 97 checks each. The stock producer included the mint with five confirmed successors through both Marrow and an all-stock chain. | Separate tests, not a new qualification. The original test counted only 14 delays on the stock control. Three chains lacked the required fork. The mint missed its 20 s inclusion deadline despite delivery over both hops. The reason for that delay is unknown. |
| Functional [release gates](#performance-gates) on two hosts | `c6cb033` | 147 of 150 passed on this build. The transaction test failed. With the timing fix in `4beacda` the same binary passed all six cases. | The original failure stands. The Cardano mainnet replay and one combined damaged-input comparison did not run. This is not a release. |
| Replay of both Prime and both Vector chains and Cardano preprod at the [fixed points](tools/state/points.json) | `2213bab27040` | 32,786,789 blocks, 8,827,065 transactions. All 4,724,858 unspent outputs and all five epoch reports matched the stock nodes. | Local replay, not peer sync. On Cardano mainnet this build matched the first five points through Alonzo. |
| Every check on Cardano mainnet from origin to the end of 2026, one run on each host | `00b7d1d7ec02`; `00b7d1d7ec02`, `3c7a628c2c35` and `3d3b79617063` in turn | 14,399,030 blocks with 128,559,618 transactions and 62,989,688 script purposes, to slot 207,122,355 (epoch 677, protocol 11.0). No block was refused. All 10,708,533 unspent outputs and the whole epoch report equal those of node 11.2.4, and both hosts wrote the same bytes. | A replay of the archive, not the [genesis sync gate](#genesis-sync). The stock node started from a certified snapshot, not from origin. |
| Every builtin at the edges of its arguments ([test](tests/plutus_builtins.py)), against the official evaluators of four node releases | `d073e32` | 51,875 runs, no difference in result, failure or units. | Two programs of a full budget take just over 30 ms. |
| Signatures and scripts on worker threads, program cache | `d073e32` | 12,885 Cardano mainnet blocks of 2022 with 547,328 transactions: 349 s of CPU time. Before the program cache: 501 s. | One range. |
| Relay sync from a stock peer on Cardano mainnet, 20,000 blocks from block 9,579,270, two runs each | `d073e32` | 219 and 228 blocks/s, 289 and 306 s of CPU time, 5.9 GB of memory. Stock 11.2.4: 55 and 69 blocks/s, 355 and 424 s, 12.7 GB. | Not the [genesis sync gate](#genesis-sync). |
| [Sync from an empty volume](tools/sync/bench.py), first 152,004 Vector mainnet blocks, two hosts | `21e24c8b1d15` | Time to serve the block and answer the state queries: Marrow 56.2 s, `cardano-node` 10.5.3 210.3 s, Dingo 0.103.3 260.5 s. After a forced stop, the three nodes recovered in 5.4, 34.7 and 5.5 s. All headers and 1,600 sampled blocks matched. | Not a speed gate: one run, busy hosts, only two transactions, last era Allegra. Dingo gave 9 of the 12 stock state answers. Marrow gave all 12. |
| Same [25 chunks](tools/state/points.json) to slot 539,996 on two quiet hosts, three rounds in rotating order | `41adfbeabd73` | Marrow was ready in 22.178, 20.234 and 20.245 s. The median of each control was over 60 s. The first full runs took 126.401 s for `cardano-node` 10.5.3 and 288.468 s for Dingo 0.103.3. The lab comparison passed. | Not a full-chain result. Each control stopped after the 60 s bound on its two repeats. Those runs give no completion time. No run exceeded the [quiet limits](#genesis-sync). |
| [Sync from origin](tools/sync/bench.py), 160 Prime testnet chunks through block 152,203 on two quiet hosts | `38493eec1ce3` | Marrow took 17.749, 17.793 and 17.819 s. Both control medians were over 60 s. `cardano-node` 10.1.4 and Dingo 0.103.3 took 133.299 and 258.798 s in their full runs. No attempt exceeded a load limit. | A Babbage prefix: 1,608 transactions, no redeemers. Two repeats of each control stopped at the time bound. These are not full-chain times. |
| Same prefix, after a forced stop | `38493eec1ce3` | All five full runs served all 152,204 headers and 10,240 sampled bodies. Marrow matched 12 state answers in each run, including all 733 unspent outputs. | Dingo matched nine. Chain-dependent state, era history and genesis configuration differed. The load readings cover sync only. |
| [Sync from origin](tools/sync/bench.py), 555 Cardano preprod chunks through slot 11,987,996 on two quiet hosts | `2213bab27040` | Marrow took 39.772, 39.124 and 39.789 s. The control medians were both over 60 s. The first full runs took 327.241 s for `cardano-node` 11.2.4 and 435.798 s for Dingo 0.103.3. All attempts stayed within the [load limits](#genesis-sync). | A Babbage prefix with 61,896 transactions and 7,224 script purposes. The two repeats of each control stopped at the time bound. |
| Same prefix after a forced stop | `2213bab27040` | Marrow recovered in 1.606, 1.506 and 1.606 s. All five completed runs served 238,054 headers and 15,470 sampled bodies each. Marrow matched all 12 state answers, including 37,547 unspent outputs. | One recovery each for `cardano-node` (59.569 s) and Dingo (2.513 s). Dingo gave 11 exact answers and one equivalent answer. |
| Vector mainnet catch-up through epoch 489, from block 10,360,734 to 10,377,361, three rounds in rotating order | `dfa9f951b9f3` | Time from release of the first header to a readable tip, the last body and three state answers: Marrow 4.20–4.55 s (median 4.48), `cardano-node` 10.5.3 27.91–33.49 s (30.56), Dingo 0.103.3 40.10–44.79 s (43.74). Median CPU time: 10.13, 65.20 and 66.67 s. | Warm databases, four CPU threads per relay, one busy host, no stepped clocks. Not sync from origin. One extra Dingo attempt reached the target after 44.21 s but failed the link check before verification. It is not in the median. |
| Same 16,627 Conway blocks: 948 transactions and 862 script purposes | `dfa9f951b9f3` | All nine completed trials returned every header and block from the archive and the same 5,450 unspent outputs. After catch-up Marrow and the stock relay matched all 12 state answers of the source. | Dingo matched nine. The era history, genesis configuration and chain-dependent state differed. The source was the stock node. The full comparison followed the timed interval. |
| Preprod catch-up from block 3,027,130 to 3,047,239 through epoch 189 | `e839a6b22b2d` | Marrow took 16.40 and 16.91 s. `cardano-node` 11.2.4 took 114.96 and 103.77 s. Each run matched all 20,109 headers and bodies and 12 state answers, including 1,805,282 unspent outputs. The blocks held 18,875 transactions and 20,963 redeemers. | Warm databases, four CPU threads, one busy host, no APIs. No Dingo run. |
| Vector mainnet slots 41,957,004–41,957,081 over four private links in `serve` | `98be053720cd` and `7ed9cfcdcda5` | With 3 KiB/s shared between links, the 12 blocks took 16 and 12 body transfers. The last byte of the slowest block reached the follower after 5.95 and 4.01 s. With an 8 s pause on one link instead, the longest delay fell from 5.06 to 0.56 s. | One trial of each case per build. The source released the next block only after delivery. |
| [Four links near the tip](tools/multisource/probe.py) in `serve`, 24 blocks, four replies paused for 8 s in the middle of a body | `a7da60f3410d` and `8779035b5232` | On the other 20 blocks, transfers per block fell from 1.55 to 1.00 and the longest delay from 621 to 49 ms. Each relay announced every block. | One private chain per build. The longest delay for a paused block was 653 and 680 ms respectively. |
| Start without a peer | `82104fa` | Vector mainnet, 10.25M blocks, after a clean stop: 0.2 s. Cardano mainnet, 9.58M blocks, after a clean stop: 16 to 26 s (stock 11.2.4: 53 and 54 s). After `SIGKILL`, with a check of all 158 GB: 226 to 318 s (stock: 4,387 s, one run). | The Vector files were in the page cache. |
| [Delay of a block](tools/cluster/epoch_tip.py) through a relay at the tip, p50 / p95 / p99 in ms, medians of two or three runs | `47122f4331bd` | Preprod, 221 blocks: header 1.4 / 2.7 / 4.1, body 2.2 / 6.3 / 9.9. Stock 11.2.4: 2.5 / 3.8 / 5.5 and 3.1 / 7.3 / 10.4. Vector mainnet, 203 blocks: 1.4 / 2.6 / 3.3 and 1.7 / 3.1 / 3.9. Stock 10.5.3: 2.7 / 3.2 / 4.0 and 3.3 / 4.2 / 4.8. | One follower on the same host. The stock runs were not at the same time. |
| [Relay at the tip](tools/cluster/epoch_tip.py), 47 Vector mainnet blocks through epoch 489, four followers, three rounds in rotating order | `49df619c622b` | Median of the round p95s over 188 deliveries, header and body in ms: Marrow 2.0 and 2.4, `cardano-node` 10.5.3 5.5 and 6.9, Dingo 0.103.3 10.0 and 13.9. All three delivered every block to every follower. | One busy host, no API clients. The source sent one block every 0.4 s. Marrow used a stepped wall clock. The controls used the host clock. Dingo started its warm-up one chunk earlier. Not a sync speed gate. |
| Same 47 blocks with 16 followers and three rounds in rotating order | `a1af8b7412c1` | Median of the round p95s for headers and bodies in ms: Marrow 2.8 and 3.8, `cardano-node` 10.5.3 5.2 and 7.1, Dingo 0.103.3 7.0 and 10.0. Each delivered all 2,256 bodies. No Marrow tip turn exceeded 50 ms in 137,647 turns. | One busy host, no APIs, one block every 0.4 s. Same clock and warm-up differences as above. This measures propagation, not sync from origin. |
| The same on Cardano mainnet at the start of epoch 451, with a block every 2 s | `dfe6927` | The first block of the epoch: header after 2 ms, body after 0.9 s. The block after it: 1.3 s. Stock 11.2.4: 2.4 s for the block after the first one and 0.4 s for the next. Medians: header 1.5 to 1.7 ms (stock: 4.1 to 5.0), body 6.0 to 7.7 ms (stock: 5.8 to 7.0). | The block that starts the reward calculation has its body after 0.23 s (stock: at most 0.02 s). One run each. |
| A repeat at mainnet epoch 451 with 21 blocks, one every 2 s | `24f77e40e5e1` and `67ec2c1b6d0d` | At slot 109,468,807 the old build took 1,035 ms in one turn. The build that prepared the payouts and stake snapshot in parts took 32.5 ms in that turn. The follower got the body after 1,029 ms and 28 ms respectively. | One run each on a busy host, no APIs. With a block every 0.4 s the second build took 2,355 ms in a turn when several blocks arrived during preparation. |
| The same 21 blocks with one block per turn on an extension at the tip | `402026b3216f` | At 2 s and 0.4 s per block, the longest turns were 36.6 ms and 20.2 ms. Both runs delivered all blocks. The follower got the first body of epoch 451 after 17 ms and 486 ms. | One run at each rate, no APIs. Short turns do not guarantee short delays. In the faster run, the next body waited 1,455 ms for the ledger index. |
| Cardano mainnet, 23 blocks at 2 s intervals through epoch 677, slot 207,100,820 | `82aa4ee4139e` and `e72c604e19c6` | The follower got the first body of the epoch after 164.0 ms and 12.7 ms respectively. The second build prepared the voting stake with the payout. After a clean stop, a replay from the preceding checkpoint without this preparation matched the stored ledger index. | No APIs. The second run had one 381 ms turn near the tip. Its height was not recorded. |
| Repeat with separate counters before and after the paced window | `9c53ccce9fb7` | All 23 blocks arrived. The first body of the epoch took 11.0 ms. The longest of 19,253 measured turns in the window took 19.5 ms. | One 80.4 ms turn near the tip before the window. This is not a 50 ms bound. |
| Same epoch, two threads, 0.4 s per block, with a 450 ms delay on the caught-up marker write | `2271ea7963ae` and `e7bc3ac857ea` | The old relay stopped for 483 ms at height 14,397,944. With the flush on a worker the relay kept processing input. All 23 blocks arrived. No turn in the paced window exceeded 50 ms. | One turn after the window took 51.7 ms. The first body of the epoch took 1.09 s at this rate. |
| First block of Cardano epoch 677 after a transaction pool tick at slot 207,100,800 | `c6cb033` and `d980ab2` | The pool tick took 1,153 ms and 7.2 ms. Its undo took 417 ms and 0.54 ms. The second build kept the prepared payout. The next block took 8.5 ms to apply. All 2,497,262 index operations matched direct application without the pool tick. | One offline replay per build. The parent at slot 207,100,797 is real. The test moved the pool clock forward three slots, not the usual one. |
| Same 23 blocks through a relay with smaller header batches near the tip | `1b34d1440d70` | At 2 s per block, the first body of epoch 677 arrived in 9.0 ms. The longest of 25,675 tip turns took 42.0 ms. At 0.4 s per block with the delayed marker, the longest of 6,885 tip turns took 35.7 ms. | Both runs delivered every block. No API clients. At the faster rate the first body took 1.05 s. These are observed maxima, not a guarantee. |
| [Cardano mainnet epoch 677](tools/cluster/epoch_tip.py) with `--ogmios-only`, eight clients and four peers, a block every 2 s | `4400dff7f90e` and `a1af8b7412c1` | All 92 bodies and 46 streamed updates arrived in each run. The longest tip turns were 42.4 and 37.4 ms. The longest address queries took 10.58 and 7.13 s. The longest reward queries took 10.52 and 7.22 s. | One run each. The newer build reads the previous values of dense ledger rows in key order. A new ledger query still waits for the commit. No Blockfrost. |
| Same endpoint at slot 207,122,355 after both runs | `4400dff7f90e` and `a1af8b7412c1` | The 24,548,540 ledger rows and all 2,160 decoded undo records matched. | The segment files differ. The size of a commit determines whether the store compresses its undo records. |
| Same 23 blocks in `serve`, one every 0.4 s | `a1af8b7412c1` | All four peers and both Ogmios chain followers received all blocks. The longest of 9,066 tip turns took 24.4 ms. | The last peer received the first body of the epoch after 516 ms. The slowest body took 965 ms. The two polling clients missed four intermediate tips in total. |
| Same mainnet epoch, blocks 2 s apart, both modes with four peers and eight Ogmios clients, then 16 peers and 16 clients | `2213bab27040` | All 920 bodies and 276 streamed blocks arrived. No tip turn exceeded 50 ms in 113,454 turns across the four sessions. The longest took 44.4 ms. | No Blockfrost index. Bulk sync had longer turns. One address query took 6.77 s while the ledger commit finished. These samples do not establish a universal bound. |
| Preprod with both APIs, through the reward calculation and the start of epoch 189 | `7da19495cd39` | The follower got all 221 blocks. The longest observed turn in the two windows was 38.5 ms. At the boundary it was 29.5 ms. The body arrived after 14.7 ms. | One run on a busy host. The trace lost events outside the measurement windows. This is not a hard time bound. |
| Vector mainnet, eight API clients and four downstream peers, through the start of epoch 489 | `428e6c5c20c9` | Both `run` and `serve` delivered all 203 blocks. Body p95 was 2.1 and 2.0 ms. No tip turn exceeded 50 ms. | One run per mode. The history API could return `503` during catch-up. |
| Same load with an extra 1.2 s on a file sync before the boundary, 74 blocks | `1b34d1440d70` and `428e6c5c20c9` | Body p95 fell from 10,111.5 to 2.0 ms. The first body of the epoch still took 659.5 ms. | One `run` trial each. Neither relay spent over 50 ms in a tip turn. Short turns alone do not prove timely delivery. |
| Preprod, eight API clients and four downstream peers, 221 blocks through epoch 189 | `d4a8e497eb41` | Body p95 was 7.0 ms. The longest of 1,238,698 tip turns took 49.84 ms. | One run. A repeat with `410e87f17659` delivered the same 221 blocks but had two turns over 50 ms. |
| Preprod at slot 80,016,534, after a repeated vote and the epoch change | `d4a8e497eb41` and `410e87f17659` | All 3,990,342 ledger rows and 129,763,904 history rows matched after restart. | Peer sync against local replay. This compares two builds of Marrow, not an independent ledger. |
| Preprod at slot 80,015,516, with the history counters on a worker | `d4a8e497eb41` and `49df619c622b` | All 3,990,344 ledger rows and 129,763,384 history rows matched after restart. | Local replay against a peer sync on the same chain. |
| Preprod at slot 80,016,262 after writing the proposal votes in parts | `abdc49e0ff8e` and `d4333d528bab` | All 3,990,342 ledger rows and 129,763,852 history rows matched. The new relay delivered 221 blocks with eight API clients and four followers. The longest of 1,462,396 tip turns was 22.9 ms. | One run against a local replay of the earlier build. Two clients that polled for the latest block every 0.2 s missed eight observations in total. Both chain followers saw every block. |
| First four reads from disk on the relay thread delayed by 65 ms each, 48 preprod blocks, both APIs | `9569702b5d7c` and `54585b78f7ff` | With eight clients and four peers in `run`, the first build made all four reads in the window. The second made none. The longest tip turn fell from 204.1 to 7.7 ms. | One trial each. Only reads in the measured interval had the added delay. This does not bound all reads. |
| Preprod, 221 blocks through epoch 189, with eight API clients and four followers | `54585b78f7ff` | Body p95 was 4.7 ms. The longest of 141,055 tip turns took 18.8 ms. At slot 80,022,149 all 3,990,324 ledger rows and 129,766,946 history rows matched a replay by `7ed9cfcdcda5` after restart. | One run. Both Ogmios followers saw every block. The clients that polled the tip missed two observations. |
| Preprod, same 221 blocks in `run`. Delay each of the first four relay-thread reads in each window by 65 ms | `49c7ef8f96a1` and `4400dff7f90e` | Moving the history reads to a worker cut the relay's file reads from 16 to zero in the two windows. The longest tip turn fell from 291.5 to 17.1 ms. Both runs delivered all 884 bodies and 442 Ogmios updates. | One trial each. Only `pread` on the relay thread had the extra delay. The new build matched 3,990,344 ledger rows and 129,765,048 history rows after restart at slot 80,018,968. |
| Same preprod windows in `serve`, 16 API clients and 16 peers | `4400dff7f90e` | All 3,536 bodies and 884 Ogmios updates arrived. Body p95 was 5.8 ms. The longest of 160,550 tip turns took 25.2 ms. | The polling clients missed four intermediate tips. The sample does not set a bound on every workload. |
| Ogmios reward accounts against the stock preprod ledger at slot 79,595,974 | `49df619c622b` | All 606 answers matched. Each run used 25,562 accounts and included 18 disconnects. No reader stayed in use. | Both launch modes, one, two and four threads. One ledger point. |
| Preprod history from 14 starting points: 3,584 headers, 3,598 peer blocks and 3,584 local blocks, with three 80 ms read delays | `49df619c622b` and `abdc49e0ff8e` | All responses matched the archive. With reads on a worker the slowest tip query fell from 160 to 8.5 ms. The relay thread made no block file reads. | One run per build. The history requests took 0.74 and 0.99 s in total. Reading ahead increased the block file reads from 34 to 43 MB. |
| The same history, without added delays or timing probes, four runs per launch mode | `abdc49e0ff8e` and `dfa9f951b9f3` | With exact lookups of each block position the median time of the 3,598 peer block reads fell from 138 to 68 ms. The process read 242 and 15 MB respectively. Header time fell from 184 to 156 ms and local block time from 241 to 224 ms. | One host. The byte count includes database files and bytes in the OS cache. Against the earlier synchronous build `49df619c622b` in a separate comparison, peer block time fell from 93 to 72 ms but local block time rose from 224 to 230 ms. |
| Ogmios WebSocket chain sync from 14 points on preprod, with three 80 ms read delays | `34cde5cea8e1` and `98be053720cd` | Both runs returned all 3,584 blocks. A separate reader reduced the slowest concurrent tip query from 159.9 to 7.6 ms. The relay thread made 3,668 and zero block file reads respectively. | One run each with four threads. The reader fetched 20.2 MB instead of 13.3 MB. |
| Kill at each file change ([store test](tests/store.py)) | `f0d3b77`, format 3 | All 312 kill points reopened at a complete state. They include 58 during a branch switch on the worker: 46 reopened the old branch and 12 the new branch. | Process stops only. |
| [Same-slot blocks](tools/arrivals/arrivals.py), both orders of the two peers | `ab2df13c2d40` | Marrow and the stock relay ended on the same block in all 16 cases. When the less preferred block arrived first, the reader got its replacement while the log sync was still on hold. | Private producers and one reader. The stock control had no delay on its disk. |
| [Power loss](tests/power_loss.py) | `55cc3d8` | 23,220 disk states, each opened at a committed point. | A model of ext4. RocksDB 8.9.1 can write `CURRENT` before the name of its manifest. |
| Bytes written, Cardano mainnet blocks 6.30M–6.36M | format 3 | 7.0 GB. Format 2 wrote 11.0 GB, format 1 about 22 GB. | The longest write, 3–4 s at an epoch boundary, is not shorter. |
| [50 relays](tools/cluster/crowd.py) on a private network, one hour with restarts, a split and a producer stop | `15ea14821b55`, format 1 | All 605 accepted payments reached a block. No node crashed. | At the check 150 s after the producers started again, four Marrow relays were behind and no stock relay was behind. |
| Same 50-relay plan with format 3 | `98be053720cd` | All 607 accepted payments reached the final chain. All relays held the same tip at the end. No process crashed. | Failed. One `serve` relay and one stock 10.5.3 relay were behind after the producer restart. After the split the same `serve` relay took 159 s on a 256 kbit/s link. The check starts after 150 s. |
| Same 50-relay plan, six producers, one 25-minute stop and one 10-minute split | `b95a4e31011c` | All 32 checks passed. All 50 relays agreed at both 150 s checks and at the end. All 615 accepted payments reached the final chain. No node crashed. | Two other attempts returned `BadInputsUTxO` during the split. The last Marrow relay took 117.7 s to catch up after restart and 70.9 s after the split. One cycle, not the six-cycle release check. |
| [Transaction admission](tools/txexercise/run.py) on private Babbage and Conway networks | `b95a4e31011c` | Both modes and both stock controls passed. The test waited for both servers to close the disconnected client's socket before it let the producers take transactions from the full pools. No resubmission was necessary. | With only the client close, the stock control kept one transaction in an earlier trial. Marrow did not. |
| [Damaged input](tests/damaged_input.py) on all sockets | `aede111` | The relay passed 21,022 cases in each launch mode. Its memory rose from 52 to 66 MB. | The [flood test](tests/local_flood.py) passed a short run only. |
| [Block forms](tools/cluster/block_offer.py) on stock 10.1.4, 10.4.1, 10.5.3 and 11.2.4 | after `d86993a` | No difference in 1,551 cases at protocol 10 and 9,717 cases at protocol 11. At protocol 9, 176 of 9,189 cases differ, all of them from node 10.4.1 only. | Node 10.4.1 reads some malformed hashes that node 10.5.3 and Marrow refuse. One case at protocol 9 has a verdict of node 11.2.4 only. |
| Transactions with a value at the edge of each field, and every Babbage form, in blocks of the same lab | `a670d07` | The verdict of the stock releases in 13,641 of 13,642 cases: 4,688 such values, most of them also with a failing script, 1,919 cases at the edges of the ledger rules and 7,035 Babbage forms on node 10.1.4. | The remaining case has no stock verdict to compare. The same malformed hashes of node 10.4.1 are left out for that node. The generators are not in this tree. |
| [Scripts with full budgets](tools/cluster/pending_load.py) from 20 peers and 5 clients | `8d16fd2` | Marrow adopts the blocks with these transactions 190 ms before their stock producer, a stock relay 33 ms after it (medians). The longest loop turn is 23 ms. | The scripts hash to a BLS curve with six times the budget of mainnet. |
| Sync from several peers at once, Vector testnet, 5 chunks | `566febc` | 23.7 s of CPU time with one peer, 26.1 s with 5 and 28.4 s with 10. Stock 10.4.1: 117 s with one and 343 s with 5. | A private network. |
| [Soak](tools/cluster/soak.py) with both APIs, 30 cycles, 29,463 s | `be340de6d40b`, format 1 | Each state and API comparison matched the stock node. | One of 9,179 payments was in a block that lost its slot. No node sent it again. |
| Build | the build scripts of this revision | One commit gave the same bundle and OCI archives on two hosts, with other home folders, cache paths, Cargo settings and compiler variables. No file of the bundle names a path of the builder. | The hosts had the same Ubuntu packages. |

Open before v1.0:

- Repeat these tests and every [gate](#performance-gates) on the release candidate.
- Measure the sync speed of all six networks on [quiet hosts](#genesis-sync) and the API speed at a full chain. The earlier speed results are superseded.
- Run all six cycles of the 50-relay recovery test. Keep the 150 s checks after a restart and after a split.
- Run the full flood test.

## Feasibility results

**Decision: continue with Blood.** Two Linux x86-64 hosts passed the offline M0 gate. Run `make fetch` once, then `make m0`. The test separates network access for dependency retrieval from the build. It also runs the header, script and store executables in temporary roots with no compiler or host package cache.

| Proof | Observed result | Limit |
| --- | --- | --- |
| Native build | Blood 0.0.26, Clang 18.1.3, Rust 1.95.0, Go 1.27.5 and RocksDB 8.9.1 | The bundle and OCI checks cover one Linux ABI. They are not a published release. |
| Network identity | The four reference CLI versions agree on all 24 genesis hashes. The profile harness accepts 18 cases and refuses 55. The loader passes 207 cases on the six pinned networks. | A profile identifies a chain, not a peer's actual history. |
| Headers | The harness passes 60 checks. TPraos tests cover the first Shelley and Alonzo headers on both Vector networks. | Signature verification alone cannot establish the right to produce a block. |
| Scripts | 53 evaluations and 55 admission checks on 50 scripts match: 47 node-recorded cases, 51 derived and 10 interface checks. | Cancellation is cooperative. The evaluator uses a Go runtime. |
| Sockets | TCP and Unix peers make progress under backpressure. The process drains or closes blocked connections at the configured deadline and rebinds both endpoints. | The reactor proof uses a frame echo service, not a complete peer. |
| Storage | The store reopens at a complete state after each kill point of a branch switch, database creation, a segment rotation and background commits. It recovers after a failed sync and a full filesystem. | A process stop is not a power loss. The [power loss test](tests/power_loss.py) is a model, not a hardware test. |

The checks are feasibility evidence. They do not establish production safety, a full historical replay or a speed advantage. Do not substitute a mock for a missing native function. If a toolchain or library fails, keep a minimal reproducer, report it upstream and wait for a tested fix. Do not change languages, bypass a check or ship a Haskell fallback.

The detailed results below, also those of the data APIs, come from builds with database format 1 (before `9249500`) unless they name another build. They are history. The release candidate must repeat them.

### Protocol and history results

`make m1` checks the network codecs and the [recordings of stock releases](fixtures/offers). The follower and immutable importer use the same checks for chain links and body commitments. The private peer tests compare each byte with the original immutable history, then restart twice. The Vector tests also interrupt a block, withdraw an announced header and refuse an unavailable range.

| Profile | Stock peer | Peer version | Last slot checked | Blocks compared |
| --- | --- | ---: | ---: | ---: |
| Vector testnet | 10.5.3 | 14 | 64,796 | 48,385 |
| Vector mainnet | 10.5.3 | 14 | 107,996 | 66,145 |
| Prime testnet | 10.1.4 | 14 | 43,189 | 2,165 |
| Prime mainnet | 10.1.4 | 14 | 16,459,203 | 20,214 |
| Cardano preprod | 11.2.4 | 15 | 107,980 | 1,126 |
| Cardano mainnet | 11.2.4 | 15 | 43,199 | 43,177 |

The Vector testnet configuration and wire recording use 10.4.1. A separate Dingo 0.103.3 peer served the first 21,417 Vector testnet blocks over version 15. Each byte matched. These tests establish interoperability at the given points, not relay parity.

### Ledger results

Marrow replayed each prefix from genesis. At the same slot and block hash, the [output comparison](tools/state/utxo.py) found no missing, extra or different entry. The [epoch comparison](tools/state/epoch.py) matched the reported accounts, pools, stake snapshots, nonces, balances and protocol fields. It does not compare every ledger field.

| Profile | Chunks | Last slot | Era | Blocks | Unspent outputs |
| --- | ---: | ---: | --- | ---: | ---: |
| Vector mainnet | 1,921 | 41,493,598 | Conway | 10,248,852 | 4,454 |
| Vector testnet | 2,132 | 46,051,199 | Conway | 10,858,699 | 8,020 |
| Prime mainnet | 3,794 | 81,950,340 | Babbage | 3,040,313 | 5,201 |
| Prime testnet | 3,821 | 82,533,577 | Babbage | 3,060,563 | 54,243 |
| Cardano preprod | 6,605 | 142,667,964 | Conway | 5,578,362 | 4,652,940 |
| Cardano mainnet | 3,349 | 72,338,378 | Babbage | 7,792,926 | 8,576,912 |
| Cardano mainnet | 9,589 | 207,122,355 | Conway | 14,399,030 | 10,708,533 |

These are fixed points, not today's heads. Vector mainnet used node 10.5.3. On Vector testnet, the published 10.4.1 release and 10.5.3 both matched Marrow at epoch 534, including all 8,020 outputs. Of these, 18 held V2 scripts and 1,287 held V3 scripts. The Prime control was 10.1.4. Cardano used 11.2.4 and [pinned block archives](tools/reference/prefixes.json). Its control used `db-analyser` to validate the original blocks, not a downloaded ledger snapshot. The control at mainnet chunk 9,589 is an exception: node 11.2.4 took the ledger state of a Mithril snapshot and validated only the last blocks.

The [Mithril archive](https://aggregator.release-mainnet.api.mithril.network/aggregator/artifact/cardano-database/025aa4f6ede4ed6955d214f359b2b8db811761b2f29ff8c5bde7b4a21acbd17f) supplies seven more chunks of Cardano mainnet for the header forecast. All 28,767 earlier file digests matched. The sync test measures through slot 207,122,355. Its source continues to slot 207,273,594. The extra blocks do not move the release point.

The Cardano mainnet comparison also matched at the Shelley, Allegra, Mary and Alonzo points. At the end of the first Babbage chunk, the two epoch reports matched at epoch 365. The reports covered 1,262,882 accounts and 3,196 pools. The independent count of the archive agreed on 50,471,413 transactions, 7,487,288 script purposes and two transactions that took the collateral path. The [transition checks](tools/transitions) record changes that share a boundary. For Byron, the [reference reader](tools/state/byron.py) reads the stock node's ledger snapshot instead of using a Shelley query.

At the end of the first Conway chunk on preprod, Marrow and node 11.2.4 agreed on 1,491,634 outputs and all 16 groups of epoch data. Marrow counted 2,251,270 Plutus purposes and 1,903 transactions that took the collateral path. The Vector mainnet run included 128,749 purposes. `script_runs` counts the planned purposes in each transaction. It is not a count of evaluator calls. A transaction that takes the collateral path can stop at its first failing script.

At preprod epoch 273, the reward update was still in progress. The two nodes matched on the epoch report, including the treasury and 478 registered pools. The output set included 726,734 inline datums. The earlier 4,200-chunk prefix also passed a separate count of the workload. Its 3,667,740 redeemer entries gave 3,660,596 distinct purposes. The ledger counts a repeated purpose and index only once in each transaction.

At preprod epoch 334, both ledgers used protocol 11.0. The complete epoch reports matched. Both output files had 30,022,845,809,798,526 lovelace, 912,944 inline datums and 34,692 V3 reference scripts. The independent block count matched 8,259,637 transactions, 10,413,959 distinct script purposes and 2,565 transactions that took the collateral path.

An early persistent preprod import exceeded 32 GiB during a large vote. With the `ledger/7` index, the import passed the vote and the next epoch boundary. After a restart at chunk 3,685, the [socket comparison](tests/governance_stream.py) matched a 214,128,110-byte governance reply and a 107,047,029-byte proposal reply. The import then continued through chunk 4,200. The epoch report and all 1,964,965 outputs matched the reference. The release must repeat this with its own index format.

The [Conway corpus](tools/conformance/ledger_rules.py) checks 377 block transaction decisions: 142 acceptances and 235 refusals. It includes two failures to decode a reference script output. All decisions agree. Some transactions fail more than one rule. The [test](pkg/ledger/conformance_tests.blood) lists the cases where the first refusal differs. It excludes 30 witness cases and one other decoding case. It starts from the recorded state at each slot. It does not run an epoch boundary.

The private [governance](tools/cluster/vote_cycle.py) and [dormancy](tools/cluster/dormancy.py) tests compare answers with node 11.2.4. They cover protocol 10 to 11, deposit returns, DRep expiry, a vote of no confidence and a replacement committee. In the dormancy test all 54 measured boundaries matched. A separate run shortened the checkpoint interval to exercise recovery during those 18 epochs.

The [execution comparison](tools/estimate/compare.py) covers 27 transactions on the two Vector networks and Prime testnet. It checks historical inputs and derived cases. The results match 45 individual execution budgets and 14 reported failures. The cases cover Plutus V1, V2 and V3 and all six purposes. When Ogmios reports only failures, the test cannot compare the budgets of successful scripts in the same transaction.

The [private transition test](tools/cluster/script_fork.py) forces Conway while the protocol version is still 7 or 8. The stock producer included a mint with both V1 and V2 scripts. The relay, reader and replay agreed on the outputs. The [horizon tests](fixtures/horizon) compare 46 refusal replies with four stock releases. An error message that contains a call stack is specific to the reference binary.

In the [protocol 11 mint test](tools/cluster/script_after_fork.py), the stock CLI built the same transaction through both sockets after activation. Each node refused the mint with one CPU step less than the required 64,100. With the full budget, a stock producer included the transaction submitted through Marrow. The token, collateral and ledger state matched after a forced restart without a peer.

The [node 11 genesis test](tools/cluster/genesis11.py) used the files from `cardano-cli conway genesis create-testnet-data`. One case used the default clock. The other ran through two short epochs. At origin and after blocks, all 128 protocol comparisons per case and point matched. These tests include initial committee terms, DReps, vote delegations and cost models. An empty vote-delegation filter asks for every delegation on node 11, but none on node 10.

With `--case cli-epoch --operator`, `cardano-cli` also read the KES status and current leadership schedule of each of three disposable pools. Both nodes gave the same 59 eligible slots. All four blocks observed in that epoch were in the correct pool's schedule. Only the stock node forged blocks.

The [schedule test](tools/cluster/leadership.py) checked three private pools over five epochs. The stock CLI gave the same current and next schedules through both Marrow modes and the stock socket. All three nodes refused the next schedule before its time window. A payment in epoch 1 increased a pool's stake for the schedule from epoch 3. After a restart without a peer, both modes returned the same schedules as before. Only the stock node forged blocks.

To repeat one comparison, use the [reference lab](README.md#reference-lab) with `--chunks N` and `tests/replay.py BINARY --pinned`. The [fixed points](tools/state/points.json) include the control release, block hash, epoch nonce and digest of all output rows. For a long Cardano prefix, first run `python3 tools/reference/reference.py --fetch --network NAME --chunks N`. Allow enough time for both programs to replay. Set the timeout on each command. For a different prefix use `--epoch` instead of `--pinned`.

### Relay and client checks

Each stock downstream reached the expected hash with only Marrow as its peer. The [socket test](tests/relay.py) keeps a reader at origin, reloads the topology and checks a restart without an upstream. The [protocol comparison](tools/clients/matrix.py) uses the stock downstream as its control: both nodes built a volatile suffix. A stock node opened on an immutable archive alone has a different acquisition window.

**Start-up defect, fixed in `11975b0`.** Earlier builds dialed no peer when the topology had only bootstrap peers or public roots and the node was far behind. The official Prime mainnet topology is such a file. The relay asked the peer governor for its targets before it reported the state of the chain. The target for root peers then stayed at zero. All earlier release tests gave the relay a trusted local root, so none of them showed the defect. The fixed build connects within one second in both launch modes, with and without a local root. No earlier build can become v1.0.

The [immutable tip test](tests/immutable_tip.py) compared both launch modes (`70f3ed3`) with running stock nodes on all six networks. Up to 2,160 blocks each node returned the origin. At 2,161 blocks each returned the first block. The 2,250 replies at ten chain lengths matched byte for byte. The client acquired the immutable state from a held tip, after release and by its point.

The *current* tip differed with only the first Cardano mainnet block available. The stock node kept the genesis boundary block that it made itself. Marrow took the first block of the chain. With two blocks available both nodes selected the same tip.

In the [Dingo downstream test](tests/dingo_transit.py), Marrow first took half the blocks from a stock node. It restarted without that peer. Dingo 0.103.3 then took the half chain from Marrow. After reconnection both relays had to serve every header and block of the prefix. Both launch modes passed on the Prime, Vector and preprod samples.

On the 43,177-block Cardano mainnet prefix, Dingo missed the 1,200 s deadline in each mode on one loaded host. The cause was the form of its Byron transactions. After its own rollbacks, Dingo offers Byron transactions without the inner kind. The earlier builds refused them at once and closed the connection. Dingo repeated the offer until the transactions left its mempool after five minutes. `serve` now accepts both forms, as a Dingo peer does. `run` still refuses them, one minute after the start, as `cardano-node` does. With the fix, two transits per mode passed on the loaded host.

| Profile | Node | Last slot | Local versions | Raw checks matched | CLI and Ogmios checks passed |
| --- | --- | ---: | --- | ---: | ---: |
| Vector mainnet | 10.5.3 | 107,996 | 16–20 | 509 | 55 |
| Vector testnet | 10.4.1 | 64,796 | 16–20 | 509 | 55 |
| Prime mainnet | 10.1.4 | 43,942 | 9–18 | 823 | 54 |
| Prime testnet | 10.1.4 | 604,797 | 9–18 | 647 | 54 |
| Cardano preprod | 11.2.4 | 107,980 | 23 | 121 | 59 |
| Cardano mainnet | 11.2.4 | 43,199 | 23 | 46 | 58 |

The checks include expected error replies, not only successful reads. They do not cover every query in every era. The Cardano prefixes use a process-local historical clock for Marrow. The test delays the last historical `AwaitReply` to the stock reader until outstanding bodies arrive. The relay has one trusted root and no peer sharing in this test. This is not a live Genesis bootstrap test.

The [two-mode check](tools/qualification/qualify.py) ran `run` and `serve` for all six profiles at revision `0227bf6`. Both hosts produced the same Linux and OCI archives. Across 12 launches, 4,924 raw replies matched. Another 34 handshake checks confirmed the extra version offer. The tests passed 242 CLI checks, 430 external Ogmios checks and 172 local answers. These results apply to the selected prefixes, not to full sync.

`serve` also offers local version 23 on Prime and Vector. At that revision, 376 checks used converted stock replies and 240 used derived values. Ogmios answered another 16 genesis queries without asking the node. Those 16 are not comparisons. The stock Apex nodes do not offer version 23. The [socket comparison](fixtures/dingowire/mapping.json) records differences between Dingo, Marrow and the stock release.

The [db-sync test](tools/cluster/dbsync.py) paired `cardano-db-sync` 13.6.0.4 with node 10.5.3 and 13.9.0.1 with node 11.2.4. Each pair passed 48 checks in each Marrow mode (`965a10ddbe7e`). The clients used ChainSync at local versions 18 and 23, respectively. The selected PostgreSQL rows matched from genesis, after separate restarts of db-sync and Marrow, and after a fork replaced governance records. This was a short private Conway chain at protocol 10. It did not test nonempty reward tables, era changes or production configurations.

The [public history test](tools/cluster/dbsync_history.py) ran `cardano-db-sync` 13.5.0.2 on Vector and 13.6.0.4 on Prime. It built one database from the stock node and one from Marrow (`41adfbeabd73`). It restarted db-sync and the node separately.

| Network | Last block number | Tables with the same rows |
| --- | ---: | ---: |
| Vector mainnet, with the change to Conway | 6,351,818 | 74 of 74 |
| Vector testnet | 5,461,408 | 74 of 74 |
| Prime mainnet, up to the end point | 3,040,312 | 73 of 74 |
| Prime testnet, up to the end point | 3,060,562 | 74 of 74 |

The table that differs on Prime mainnet lists failed downloads of pool metadata. It had 210 rows with the stock node and 211 with Marrow. db-sync samples pending downloads at random. Two databases from the stock node can differ in the same way. The comparison excludes `epoch_sync_time`, which records the duration of the run. The test had no fork and used PostgreSQL 16.15 instead of 14.10.

The [Kupo test](tools/cluster/kupo.py) compared four sources: the two node sockets, Ogmios 7.0.0 on the stock node and built-in Ogmios. Kupo 2.12.0 passed 257 checks in `run` across a branch switch and forced restarts. A reference script spend passed another 93 checks. A separate `serve` test passed 10 checks on a Prime testnet archive through block 69,423. These tests exclude Byron and pruned stores.

With the [2026-12-29 wallet](https://github.com/cardano-foundation/cardano-wallet/tree/520e67ffb9a20665911231e6e4689eefeb2bf253), the [wallet test](tools/cluster/cardano_wallet.py) passed 60 checks in each mode (`c8419e956c18`). Node 11.2.4 and Marrow accepted local version 23. The checks include pool rewards, DRep voting power, restarts of the nodes and wallets, and a clock past the forecast horizon. No user wallet or balance was involved.

The stable 2026-10-07 wallet offers only versions 16–22. It worked with its bundled node 11.1.3, not with either 11.2.4 socket. With 10.5.3 it passed 53 checks, but its stake pool request failed on both servers. The [Vector Compose](DESIGN.md#operator-contract) wallet `2023.12.18` offered only version 13. Both Vector nodes refused it, as did Marrow. The Prime `apex-wallet:2024.9.29` used version 16. On each Prime network 13 reads agreed before and after a wallet restart. This includes `past_horizon` on pool reads of an old capture.

On private genesis files the four pinned node versions agreed with Marrow on 44 Alonzo price and execution limit cases. All 248 fields in 28 valid initial voter cases matched. Four more inputs had an invalid `delegs` list. All servers rejected them. In 16 other cases the stock nodes accepted delegations with an unknown stake credential or pool. Marrow refused those inputs.

The [connection tests](tests/duplex.py) ran both protocol directions on one TCP connection. On Prime testnet the relay served 1,069 headers and 20 blocks while it synchronized. It respected initiator-only roots and the peer-sharing setting. In a separate preprod test a root behind a firewall opened the only upstream connection of `run`. The relay resumed from the same point after a disconnect and did not use an unrelated peer on the same host. Dingo does not know such roots, so `serve` dials them.

Two Marrow relays synchronized on a private link with a 50 Mbit/s limit and a 20 ms round trip. During the transfer, `SIGHUP` made the upstream request data from the downstream on the same connection. With `4418622825f3`, one connection lasted 379 s and the downstream received 57,981 more blocks. Before the fix (`55a72d882794`), the transfer used four connections. Both relays missed the 12 s ping limit then. One run each, on a shared host.

In the [firewalled root test](tests/inbound.py), the relay demoted a peer with ChainSync and BlockFetch replies outstanding. It finished those exchanges, kept the TCP connection, served blocks in the reverse direction and restarted the initiator protocols on that connection. `serve` follows Dingo here: a hot valency of 0 sets no limit, and a local root stays hot.

The [peer-sharing test](tools/cluster/share_follow.py) gives the learner one seed. After 300 s it learns a new upstream. The test cuts the seed connection. Marrow passed as the seed and as the learner in both launch modes with `cardano-node` 11.2.4. The stock-only control also passed. Only the advertised address appeared in the reply. All five cases received the next five blocks from the sole producer without a byte difference.

The older 10.5.3 learner sometimes discarded the single correct reply. Its network library [passes the random salt as the peer count](https://github.com/IntersectMBO/ouroboros-network/blob/e2e346a42beb08dcac515d4ff2a9c1d2d55eb816/ouroboros-network/src/Ouroboros/Network/PeerSelection/Governor/KnownPeers.hs#L180-L278). The [newer library](https://github.com/IntersectMBO/ouroboros-network/blob/f4bf3dd066553e48695800a4df0c5b0870060400/ouroboros-network/lib/Ouroboros/Network/PeerSelection/Governor/KnownPeers.hs#L180-L286) separates the two types. Select `--node 10.5.3` to use the old control. A decoded address alone does not pass the test.

The [Genesis check](tests/bootstrap.py) used preprod and node 11.2.4 without trusted local roots. With a minimum of 3, 5 or 6 ledger peers, both nodes stopped at block 2,159 when one peer was missing. In the ten-pool test, both programs reached all ten endpoints. With a minimum of six, each lost its busiest header source after the missing peers returned. Both reached block 8,685. All 16 local answers and 558 sampled blocks matched. The endpoints used one stock source. This tests the peer threshold, not independent sources of stake.

The [closed cluster](tools/cluster/cluster.py) uses two or three independent stock producers. A private payment sent only to Marrow reached a producer and entered a block. The relay switched branches at the rollback limit and retained its branch one block beyond that limit. It rejected a changed body and selected the valid alternative with no new header. Separate runs tested loss of every upstream, delayed bodies and stalled readers.

In a 120-second BlockFetch test, a reader started KeepAlive, took 512 bytes per second and then drained all 362 ranges (4,706 blocks) without a byte difference. Marrow closed a second connection after 40 seconds when that reader stopped in the middle of a segment. The stock relay kept both connections. The test requires a slow peer to finish and allows a relay to disconnect a stopped peer.

The [recovery test](tools/cluster/soak.py) ran 12 cycles with two private producers and a stock downstream. Each cycle included 600 s of load, an outage and forced stops during catch-up and during load. The relay lost no announced block on restart. All 2,357 transactions sent through it reached blocks. During the six slow reads, the reader received all 834 requested ranges. Before the peer clock fix the relay closed the connection after 247,808 bytes. The test used a rollback limit of five blocks.

The [clock test](tests/clock_correction.py) changed only the wall clock of the test relay. On a Prime testnet prefix both launch modes held back a future block, caught up after correction and kept the recorded tip across further clock changes and restarts. With the clock 30 days ahead, `serve` stayed live but not ready. It became ready again without a restart.

At preprod slot 79,595,974, the [epoch query test](tests/epoch_stream.py) matched the 227,659,462-byte epoch state and the 227,698,912-byte new epoch state from node 11.2.4. It also matched the CBOR wrappers. During the epoch state query, peak resident memory above idle fell from 217 MiB to less than 1 MiB when the relay read the governance state in pages. This compares two runs on the same stored ledger. It is not a bound on total memory.

The [arrival test](tools/arrivals/arrivals.py) releases two blocks from the same slot in eight orders. This includes a header that arrives during a disk write. The relay and its reader selected the same block as the stock control. The [transaction test](tools/txexercise/run.py) also checks expiry, conflicting and dependent payments, a full pool, held monitor snapshots and resubmission after a fork.

The [external client test](tools/cluster/clients_flow.py) checks payment, delegation, mint evaluation, submission, held states and followers across a fork and forced restarts. With Ogmios 6.15.0 and three stock 11.2.4 producers, 135 checks passed in `run` and 139 in `serve`. Two transactions lost their blocks. `run` left both out of its pool. The [Dingo policy](DESIGN.md#selection-and-validation) in `serve` restored the one without a conflict. It entered a new block.

The `--reference-spend` case used Ogmios 6.8.0, 6.10.0 and 6.15.0. The CLI and both Ogmios clients gave the same budget for a V2 spend with an inline datum. The script came from a reference input. That input and the collateral stayed unspent.

The [fork comparison](tools/forkproof/forkproof.py) uses a stock relay as a control. It checks payments, stake registrations, deposits and governance records on competing branches. It also checks which state the client sees during a switch, after a forced stop and at later epoch boundaries. The private chain uses a short rollback window. A pass there does not prove full-size fork behavior.

The [enactment test](tools/cluster/enact_rollback.py) crosses an epoch boundary on each side of a fork. The branches disagree on a treasury withdrawal, deposit refunds and committee votes. All 33 relay checks and 58 stock expectations passed. A held query kept its point, three chain readers saw the rollback and the winning state survived a forced restart without a peer.

The [long fork test](tools/cluster/contested.py) used two independent branches with a rollback limit of 2,160 blocks. Both relays moved from that limit on the sparse branch to the same tip 5,401 blocks past the fork on the dense branch. Marrow took 3.44 s. The stock node missed the 30 s deadline. A separate observation recorded its switch at 47.99 s. The stock timing check remains a failure. One trial does not establish a speed ratio.

With `--ledger-peers`, the [same test](tools/cluster/contested.py) uses no trusted root. Ten proxy addresses with synthetic stake serve two independent branches. Both relays stopped at height 2,160 with four endpoints available. When all ten became available, both dropped the sparse peers and served the entire denser branch. With `--keep-sparse-online`, Marrow also finished after the sparse peers reconnected.

The [transaction request test](tests/tx_init_delay.py) passed 14 cases against node 10.1.4, 10.4.1, 10.5.3, 11.2.4 and Dingo 0.103.3. In `run`, the first request asks for three IDs 60 seconds after `MsgInit`, not after the handshake. KeepAlive still works during the delay. Only the node 11 profile uses `TxSubmissionInitDelay` from the configuration. The three-ID test also matched the order of requests for two bodies and then one. In `serve`, the first request asks for ten IDs immediately.

The [Byron check](tests/byron.py) sent four original historical payments through two Marrow relays to a stock node in the isolated lab. The [pool check](tools/txexercise/run.py) uses a separate private network. The Dingo limit counts the submitted bytes and the outputs that the pool retains. The monitor reports the ledger measure. A payment can fit the second limit and wait at the first.

The [watermark checks](tools/txexercise/watermarks.py) cover eviction of an oldest payment, removal of its dependent, immediate refusal above the rejection threshold and reuse of the same session. All 33 checks passed in each of Babbage and Conway in `serve` mode. The separate `run` scenarios passed all 32 checks in each era. These scenarios keep the different rollback rules of the two launch modes.

The [restart checks](tests/relay_restart.py) cover interrupted writes, restart from a partial log, client reads across stops and signals during recovery. They model loss of data without a completed sync. They do not simulate a disk that fails to preserve a completed sync.

The [checkpoint test](tests/checkpoint_fault.py) interrupted a first import and a rotation during `replay --resume`. It also dropped an unsynced write, stopped just after a sync and sent `SIGTERM` during a write. After recovery, all four runs agreed with the stock node at height 337,567 on preprod. Each check covered 21,550 sampled blocks and 16 local answers.

The [local checkpoint check](tests/checkpoint.py) compared normal recovery with a full replay of the same stored blocks. Each path had to serve the stock block samples and the same local state.

On 3,027,098 preprod blocks, `replay --resume` with a full output and epoch export took 1,895.82 s with 187,340 blocks after the checkpoint. A checkpoint at the end of the immutable history left 2,160 blocks to replay. The repeat took 134.85 s and returned the same 514,149,446 bytes.

All 12 [migration rehearsals](tools/migration/rehearse.py) passed. Each restored the original database unchanged. The old program then caught up to the same block. Dingo needed `--dingo-single-peer` in the lab on the four Prime and Cardano histories. This changes the control's bootstrap settings, not Marrow's. It does not prove public bootstrap.

For revision `0503bc5`, two clean builds produced identical Linux and OCI archives. The [image checks](tools/image/smoke.py) started both entrypoints on each network. They checked the socket version, origin and system start against the selected genesis. Four profiles share a network magic, so a handshake alone cannot identify the chain. All 12 isolated relays stopped cleanly on each host.

The [image sync test](tests/image_sync.py) started the same two images on empty volumes. A topology reload added one Prime testnet peer. Both images reached block 1,068. After a restart without a peer, each still matched 16 stock ledger answers and 64 sampled blocks. Both stopped with exit status 0 and left the source files unchanged.

For revision `52cfc63`, the two offline builds produced the same Linux archive (`485d6c465ed8`) and OCI archive (`d99c81c6cb10`). The image test also ran with `--api`. In both images, the Ogmios HTTP tip, an acquired WebSocket session and the Blockfrost block by height and latest block matched the stock node before and after a peer-free restart.

For revision `4bd4dc6`, both hosts reproduced the Linux bundle (`35e9d5c3e0cb`) and OCI archive (`225f8459a2be`). All 12 mode and network combinations passed the image startup checks on each host. The Prime testnet image sync and restart checks passed with and without the data APIs.

### Two-host sync measurements

The [sync benchmark](tools/sync/bench.py) measures the time to a durable, readable and fetchable tip. Neither a single run nor a local history replay qualifies for the [performance gate](#performance-gates).

All speed, memory and write figures below are superseded. Builds with database format 1 made them, and formats 2 and 3 change what a node writes and how it restarts.

Each receiver in the two complete comparisons started three times from an empty directory. An independent `cardano-node` host served the blocks. The controls ran the release of the profile and Dingo with full validation. The run order changed in each round.

**Prime testnet**, 3,060,563 blocks through slot 82,533,577:

| Receiver | Median time to ready | Range | Median CPU time | Highest process memory | Median restart |
| --- | ---: | ---: | ---: | ---: | ---: |
| `cardano-node` 10.1.4 | 4,048.31 s | 3,878.03–4,214.08 s | 7,688 s | 621 MB | 128.33 s |
| Dingo 0.103.3 | 5,959.16 s | 5,881.09–5,980.59 s | 10,285 s | 3,720 MB | 52.53 s |
| Marrow (`d8cd24592d7a`) | 924.49 s | 831.43–1,016.54 s | 1,695 s | 299 MB | 15.38 s |

**Prime mainnet**, 3,040,313 blocks through slot 81,950,340:

| Receiver | Median time to ready | Range | Median CPU time | Highest process memory | Median restart |
| --- | ---: | ---: | ---: | ---: | ---: |
| `cardano-node` 10.1.4 | 4,198.65 s | 4,134.71–4,418.64 s | 7,998 s | 619 MB | 113.93 s |
| Dingo 0.103.3 | 6,097.86 s | 6,052.05–6,290.70 s | 10,502 s | 3,533 MB | 33.60 s |
| Marrow (`d8cd24592d7a`) | 856.84 s | 852.42–873.70 s | 1,652 s | 249 MB | 19.95 s |

After a forced stop, every receiver served all headers and the sampled blocks: 244,544 on testnet and 193,754 on mainnet. Marrow gave the exact stock answer to all 12 state checks, including the full UTxO. It took 23% and 20% of the time of the faster control. It wrote 16.4 GB and 13.9 GB, `cardano-node` 6.2 GB and 5.8 GB, and Dingo 34.2 GB and 30.6 GB.

These results are evidence of speed only, for two reasons. This build has the start-up defect above. The receivers had CPUs of their own, and other processes used at most 4% of them, but other tests used the remaining cores, the memory and the disk of the same hosts. The release candidate must repeat the runs on [quiet hosts](#genesis-sync).

**Vector, one full run per receiver.** These are single observations, not medians. All receivers served the same headers and sampled blocks. Marrow and `cardano-node` matched all 12 state checks, Dingo nine.

| Receiver | Mainnet, 10,248,852 blocks | Restart | Testnet, 10,858,699 blocks | Restart |
| --- | ---: | ---: | ---: | ---: |
| `cardano-node` 10.5.3, 10.4.1 | 15,795.97 s | 340.52 s | 14,743.36 s | 359.46 s |
| Dingo 0.103.3 | 16,802.26 s | 6.90 s | 17,417.03 s | 127.03 s |
| Marrow (`d8cd24592d7a`) | 2,738.21 s | 33.69 s | 2,814.05 s | 41.92 s |

One longer Vector mainnet trial used build `a51e65df8069` and a separate 10.5.3 source host. Marrow reached the pinned Conway point at slot 41,493,598 in 1,906.01 s. It recovered in 41.02 s after `SIGKILL`. All 12 state checks, 10,248,852 headers and 122,944 sampled blocks matched. The peak process size was 322 MiB. The memory group peaked at 6,114 MiB, including the file cache. This trial has no paired controls or repeats. It does not pass the release gate.

After restart, Marrow and `cardano-node` matched all 12 state replies. Dingo matched nine, including the seven [required for that control](tools/sync/probe.py). Its era history, genesis configuration and chain-dependent state differed. Each successful sync run has a `post_restart` row in the [release report](tools/release/evidence.py). It separates exact matches, equivalent values, differences and unavailable replies.

One run to Cardano mainnet block 6,237,103 (Alonzo) with `230b814053c2` took 5,688 s to ready and 290 s to restart. `cardano-node` 11.2.4 took 11,158 s and 626 s. One run each does not pass the gate.

## Relay implementation

### M1 — Network identity and codecs

- Parse the reference configuration formats. Resolve genesis paths relative to their configuration file. Validate the file set against a separate, pinned profile manifest.
- Implement bounded CBOR decoding and encoding. Retain the original bytes for header and transaction hashes, witnesses and retransmission. Separate disk, peer and local-client formats.
- Test the [Ouroboros message schemas](https://github.com/IntersectMBO/ouroboros-network/tree/f4bf3dd066553e48695800a4df0c5b0870060400/cardano-diffusion/protocols/cddl) and [reference byte fixtures](https://github.com/IntersectMBO/ouroboros-consensus/tree/88ae3dbc203891130b77247d9efd0f5606da1533/ouroboros-consensus-cardano/golden). Add protocol traces for each negotiated version. A schema match alone does not prove a correct session.
- Swap two profiles with the same magic. Change a genesis newline, a topology mode and an era override separately. Require a specific error or the correct profile behavior in each case.

### M2 — First end-to-end follower

1. Run the handshake, mux, KeepAlive, ChainSync and BlockFetch on a private chain. Bound the bytes in flight. Test an unavailable range, a disconnect during a block and a rollback during a request.
2. Fetch Vector testnet history from origin through slot **43,200**. Save and reopen the chain. Compare the first Shelley header and parent with the stock node. Repeat on Vector mainnet through slot **86,412**. These [two historical cases](https://github.com/blinklabs-io/dingo/pull/8168) catch a wrong mainnet rule.
3. Import plain immutable block history from a stopped copy of each reference store into a fresh Marrow store. Compare the bytes with peer input. Test truncated and missing chunks. Treat all imported blocks as unvalidated until M3 checks them.

A follower can report downloaded progress. It must not report ledger readiness, serve an unvalidated chain or accept transactions.

### M3 — Implement the ledger in testable slices

| Slice | Implement | Compare at a fixed block hash |
| --- | --- | --- |
| Byron | Genesis balances, delegation, boundary blocks, header and transaction rules | Initial supply, spent outputs and translation into Shelley |
| Shelley to Mary | TPraos, staking, pools, rewards, epoch snapshots, native scripts, time bounds and multi-asset values | Epoch transitions, stake distributions, rewards, nonces and value conservation |
| Alonzo and Babbage | Phase 1 and 2 validation, collateral, invalid-script branch, reference inputs and scripts, inline datums, transition to Praos | Per-redeemer execution units, failure class, consumed inputs and resulting outputs |
| Conway and later active rules | Governance, votes, deposits, committee state, protocol updates and script semantics | Enacted parameters, governance state, treasury, reserves and script outcomes |

Replay the actual activation sequence of each network. Include zero-length eras and multiple transitions at one boundary. Test Prime testnet's first reward rounds and Prime mainnet's Mary–Alonzo–Babbage boundary. Apply changes of protocol version within an era too.

Use [ledger specifications and codecs](https://github.com/IntersectMBO/cardano-ledger), the [executable specification examples](https://github.com/IntersectMBO/formal-ledger-specifications/tree/15b60af624de190ad6c27841377a31dd227d0ec6/conformance-example), [Plutus vectors](https://github.com/IntersectMBO/plutus/blob/261766ad1d582bce8c86bad1af7a3b0e5355b21c/plutus-conformance/README.md) and [node diversity scenarios](https://github.com/pragma-org/node-diversity-conformance/tree/03e2ce3a189f702796518987c33a61c91f1c03f5/scenarios). Supplement them with historical budgets and failures. Valid blocks alone cannot prove rejection behavior.

**Exit:** replay each chain from genesis to a pinned block. Compare normalized state at each transition, at selected epochs and at the end. Include a sorted digest of the entire UTxO set and a way to locate the first different entry. Stop on an unexplained difference. Never repair it with a block-specific exception.

### M4 — Relay and fork choice

- Add inbound peers, peer selection, discovery, negotiated sharing, range serving, pipelining and the configured bootstrap mode. Switch between bulk and near-tip scheduling. Run from origin with a stock node connected **only** to Marrow downstream. Compare both against a separate reference node.
- Use two and three independent stock producers in a private network. Force same-slot competitors, delayed bodies, a better candidate while an earlier one is in flight, and a header during a ledger commit. Reorder arrival and completion independently. Include an invalid preferred body and a peer that goes silent.
- Exercise forks at the rollback limit and one block beyond it. Interrupt a switch at each durable boundary. Compare the winner, ledger, nonce, stake and subsequent client stream after recovery. Check for a lost candidate without waiting for another block to trigger selection.
- Disconnect peers individually, then all at once. Check recovery on reconnect, catch-up after a long stop, and service to a slow downstream. A slow consumer must not block other peers.

**Exit:** no lasting split, lost valid candidate, invalid adoption or state mismatch. Record the time to select and propagate each winner against the stock control. Require a bounded response even if no further block arrives.

### M5 — Transactions, socket and launch modes

Prove admission and revalidation with valid, expired, duplicate, conflicting, dependent and over-budget transactions. Include concurrent block arrival, rollback and a full mempool. Send in both peer directions. A private stock producer must include a valid payment that reached it only through Marrow. Never submit a test payment on mainnet.

Apply the [operator contract](DESIGN.md#operator-contract) to both launch modes. Start the original clients, not just a Marrow test client. Check tip, era history, slot conversion, parameters, UTxOs, stake, rewards, governance where active, chain rollbacks, mempool snapshots, evaluation and submission. Exercise each declared query version, including error replies. Keep a reader open while the tip changes. Restart both sides independently.

**Exit:** the same launch files work after the approved image or binary and volume change. The selected clients, readiness checks and monitoring rules work without edits. Publish the tested versions and exclusions. Do not mark a whole db-sync stack compatible.

### M6 — Release the relay

For each network, freeze the candidate and reference versions. Recheck the active era and supported wire versions. If a target has changed, update the implementation and repeat affected tests. Retain the older fixtures.

Require M1–M5, the sync gates below and an upgrade and rollback rehearsal. Repeat the release build on a clean host. Publish the binary, container digest, checksums, dependency versions, supported configuration matrix, benchmark inputs and results. Include the migration and recovery procedure. **A failed gate holds v1.0.**

## Performance gates

### Genesis sync

Use identical, independently hosted, high-capacity peers serving a frozen chain. Start each candidate with an empty volume. Time from process start until the selected end block is durable, local state is queryable and a downstream can fetch it. Record the time of each event. Use a controlled clock or fixed-end readiness test so an old capture does not look like a stalled live node.

Compare against both pinned releases, `cardano-node` and Dingo. Match the profile, validation work, topology policy, index duties, CPU, memory, storage, cache state, link limits and end `(slot, hash)`. Verify final state and work by era. For [Dingo](https://github.com/blinklabs-io/dingo/blob/v0.103.3/internal/config/config.go#L2594-L2608), require historical and strict UTxO validation, no tip intersection and no Mithril. Publish both controls. If either control has no complete run, Marrow cannot pass.

| Workload | Required elapsed time versus the faster control |
| --- | --- |
| Vector mainnet peer sync | At most two thirds (1.5× rate). Aim for half (2×). |
| Each other v1.0 network | Faster than both controls. A tie does not pass. |

Alternate run order. Compare medians of repeated clean runs and publish the spread. Check that the peers have spare capacity. Record CPU time, peak memory, bytes written, validation counts, queue stalls and restarts. Report ordinary network sync, outage recovery, local replay and any future snapshot restore separately. None can replace this test.

With `--stop-slower`, each control must first complete a sync, restart and state comparison. A later run can stop if it still advances below the target after the slowest Marrow time so far. On Vector mainnet use 1.5 times that time. Round up to a whole second, with a minimum of 60 seconds. Publish only a lower bound for a stopped run. Do not count it as a restart or a state check. Use these bounds and the completed times to compute a lower bound on each control median. A stopped run took strictly longer than its bound. If the bounds do not prove the required advantage, repeat the comparison without early stops. Never stop Marrow early.

Keep other work off both hosts. Separate cores are not enough, because processes share the cache, the memory bandwidth, the clock speed and the disk. A run does not count if other processes use more than 5% of its CPUs, 5% of all CPUs of either host or 20 MB/s of its disk. Measure it again at the same place in the order, whatever its result was. Publish the void tries.

### Data APIs

Use the same Vector mainnet data, point, hardware, payloads, connection reuse and concurrency against pinned Dingo. Run each API separately. Freeze the request mix before tuning. Include both a stationary point and a moving tip with rollbacks. Compare response values and errors with the applicable specification and the ledger, not just with Dingo.

| Workload | Examples | p95 latency | Sustained correct responses per second |
| --- | --- | ---: | ---: |
| Common reads | Tip, parameters, one output, small address, transaction by hash | ≤ 80% of Dingo | ≥ 120% of Dingo |
| Large reads | Whole UTxO set, busy addresses, long paged histories, pool blocks | ≤ 80% of Dingo | ≥ 120% of Dingo |

Compare latency at the same offered load and throughput at the same latency and error limits. No p99 regression in either workload. No regression in relay propagation under load. Report CPU per correct response, index delay and individual slow endpoints. Wrong, stale or failed answers never count as fast successes. If Dingo lacks a route or returns incorrect data, publish that separately. Do not claim a speed ratio for it.

Use the [quiet host limits](#genesis-sync) for these measurements too. In each step, measure other work on the server cores, on all host CPUs and on the data disk. Repeat a step above any limit at the same position in the sequence. Keep the result of every attempt. An incorrect answer still counts as a failure. Without all three measurements the speed result is unproven.

## Optional APIs and block production

The [pinned contract checker](tools/apilab/contracts.py) covers 34 Ogmios methods and 116 Blockfrost routes. It excludes the Ogmios file dump, the HTML dashboard and services that need more than chain data. Its 747 upstream Ogmios examples check the checker, not Marrow. [Paired measurements](tools/apilab/workload.py) compare correct answers at a fixed point. They do not replace the moving-tip tests.

### API results

One Linux executable (`44d3c4e50a44`) passed all 238 named cases and the successful-answer check in the [coverage matrix](tools/apilab/coverage.py). Seven recordings supplied 1,279 exchanges. The Prime testnet sample ends at block 58,537 and the Vector mainnet sample at 504,627. The other five samples use private Conway chains. Each sample records the executable digest. The checks cover the response format, method, status and case expectations, not every value in every result.

| Interface | Successful reply | Only expected errors | No request |
| --- | ---: | ---: | ---: |
| Ogmios JSON-RPC | 34 | 0 | 0 |
| Ogmios HTTP health and metrics | 2 | 0 | 0 |
| Blockfrost | 116 | 0 | 0 |

The [older proposal metadata route](https://github.com/blockfrost/blockfrost-backend-ryo/blob/97ed2674573e9bb2066b7eb64af915643b56af73/src/routes/governance/proposals/tx-hash/cert-index/metadata.ts) needs a document from outside the chain. Both modes returned the exact bytes of a [local document](README.md#governance-documents) with a matching hash and refused to start after a one-byte change. Without that file, all named cases still passed, but this route gave only `404`. The action-ID route still returned the on-chain anchor. Neither mode fetches URLs.

The [stock client check](tools/apilab/client/proof.mjs) passed 24 reads with `@cardano-ogmios/client` 7.0.0 and `@blockfrost/blockfrost-js` 6.2.0 on Prime testnet. The [private payment test](tools/cluster/api_payments.py) with `--paired-values` passed 129 checks in each mode (`1afb4c35972f`). The checks include the extra outputs of Lucid and Mesh, script budgets, duplicate and conflicting payments, invalid requests and inclusion by a stock producer. With two payments pending, `/network` gave the committed supply. Only the fees left circulation after inclusion.

The [asset test](tools/cluster/api_assets.py) checked 491 replies before and after spending the outputs. Its large-account case put 1,153 distinct assets in 72 outputs. After a spend, 1,121 remained in 70 outputs. All 60 replies in each launch mode matched the stock outputs. The checks included address and account totals, metadata and both page orders.

The [governance test](tools/cluster/api_epoch.py) checked 69 Ogmios and 467 Blockfrost results across five epochs. It followed proposals through ratification, enactment, expiry and removal. It also checked filtered DRep pages before and after retirement. With [16,386 registered DReps](tools/cluster/api_registry.py), both modes returned the full stock Ogmios list. Four simultaneous Blockfrost scans left the tip readable. A fifth scan got HTTP 429. Closing a client freed a slot for another scan.

The [treasury fork test](tools/cluster/api_enact.py) passed 98 checks. An acquired Ogmios session kept the old accounts and treasury until release. Fresh reads saw the winning branch. After a forced stop of `run`, `serve` reopened the same database without a peer. The 12 Ogmios and 10 Blockfrost answers at the winning point stayed the same.

With `--cancel-retirement`, the [pool test](tools/cluster/api_pools.py) compared 45 local, 64 Ogmios and 375 Blockfrost replies in each mode (`b0e7bef6923d`). A new registration canceled a scheduled retirement. The ledger kept both delegators. The later retirement returned the deposit once. The relay lists on the pool and transaction routes gave port `0` for an SRV name.

On two private chains, all 862 [stake pages](tools/apilab/members.py) matched the Blockfrost SQL results for db-sync 13.6.0.4 and 13.9.0.1. The first included a delegator with zero stake. The second omitted that row and reversed the order in each group of 2,000. Each comparison used pages of 73 and 100, for both pools together and for each separately. Neither database had epoch stake rows for epoch 0.

An independent check used recorded replies of the official [backend](https://github.com/blockfrost/blockfrost-backend-ryo) `97ed267` with db-sync at the pinned end points. Marrow (`66c10ba0be75` and `54769487616a`) gave the same answer to 485 of 521 requests on Vector mainnet and to 436 of 461 on preprod. Both launch modes returned the same bytes. The backend failed on 54 more requests. Each difference has a known cause:

- The backend has the Cardano mainnet genesis values in its code. On Vector its epoch times, epoch length, start time and maximum supply are wrong.
- Its live stake leaves out returned governance deposits. On Vector these are 2,000 AP3X. Its circulating supply includes them.
- It gives several PlutusV3 cost parameters the name of their neighbor. The values and their order agree.
- db-sync adds the current epoch and the stake of the next epoch later than Marrow.
- The last digit of some `active_size` values differs.
- Marrow states that it did not fetch a pool metadata file.
- On two preprod pages, the backend lists an asset twice. The two quantities add up to the one Marrow gives.
- One preprod account registered and deregistered in the same transaction. For `order=desc` Marrow reverses the order of these two certificates. The backend does not.

This check found one fault. Marrow listed reference inputs after the spent inputs of a transaction. It now lists them first, as the backend and Dingo do.

At preprod slot 79,595,974, the [large-reply test](tests/api_votes.py) compared all 3,243,761 votes on eight proposals with the stock ledger. It also checked 58 registered DReps and 669 delegators. At epoch 334 Marrow (`aac24c84a476`) matched 37 direct Ogmios 7.0.0 replies. The reference closed the connection on `rewardsProvenance`. A separate comparison with the stock epoch state matched 90 pools and 8,905 delegators over HTTP and an acquired WebSocket.

The [stake test](tests/api_stake.py) compared 23,559 account summaries at that earlier slot and 28,054 at epoch 334 with the stock ledger. The pool list, voting stake, named pools, pool performance and projected rewards matched Ogmios 7.0.0 for 420 and 588 pools, respectively. Both HTTP and WebSocket refused oversized projections without a partial success. The WebSocket still answered a tip query.

The [withdrawal test](tools/cluster/api_withdrawals.py) followed reward credits, withdrawals and deregistration over seven private epochs. For a reward account that delegated its vote but not its stake, Ogmios 7.0.0 returned zero. Marrow returned the balance that `cardano-node` held. The test reports this difference separately.

The [address test](tests/api_pages.py) checked both page orders, inclusive ranges and a page boundary between transactions of the same block. The two addresses had 1,389 and 709 transactions on Prime testnet at block 152,203. In the [index recovery test](tests/api_recovery.py) a simulated power cut removed 54 unsynced history blocks. Without a peer the relay rebuilt them from its ledger database. All 157 replies matched. A separate test removed the complete history and compared the rebuilt answers.

The [history upgrade test](tests/api_upgrade.py) changed from format 5 to 6 and back at Prime testnet block 69,423. A forced stop interrupted the new index at block 28,985. All 801 replies matched after the restart, after a clean rebuild and on return to the old build. Each build left the files of the other format unchanged. This prefix has no Calidus key. The [pool tests](pkg/bfepochs/bfepochs_tests.blood) use synthetic registrations from `pg_cardano` 1.3.1. They check the pool signature, nonce order and rollback.

The [direct Ogmios check](tools/apilab/ogmios7.py) compares the v7 server on the stock node with the built-in service. It counts a closed reference connection as missing evidence. The [Dingo comparison](tools/apilab/paired.py) can start with two empty stores or two closed copies. The time to open an existing store does not count as sync time. The [moving-tip test](tools/cluster/api_load.py) measures block delivery with and without API requests. The [fork test](tools/cluster/api_switch.py) checks that the service never mixes the two branches.

At preprod slot 79,595,974, both launch modes (`cae6c4e1fbb9`) served Ogmios wallet queries over HTTP and WebSocket with one, two and four threads. The 504 replies matched the stock outputs for 208 addresses. The largest reply held 3,747 outputs. The reader count returned to zero after each group of disconnects (108 in all). These tests used a closed ledger and included explicit point acquisition.

At Vector mainnet block 10,248,851, [both launch modes](tools/apilab/reopen.py) matched 27 Ogmios and 90 Blockfrost expectations each (`05e57c88ca46`). The tests used the same closed copy without a peer. The cases include [busy addresses](tools/apilab/busy.py), [balances](tools/apilab/balances.py), [certificate and DRep queries](tools/apilab/special.py), nonces, live stake and reward calculations. The expectations came from the stock ledger and original blocks.

At that same point, Marrow (`3e938d3d7a88`) matched 277 [pool history and block queries](tools/apilab/pool_history.py). Dingo 0.103.3 matched 251. It included the current epoch on 24 history pages and returned an empty list instead of `404` for two unknown pools. The [reference query](https://github.com/blockfrost/blockfrost-backend-ryo/blob/97ed2674573e9bb2066b7eb64af915643b56af73/src/sql/pools/pools_pool_id_history.sql) excludes the current epoch. Block counts came from the headers. The comparison omits stake and reward fields where no stock snapshot supplies them. It does not measure speed.

At Prime mainnet slot 81,950,340 and Prime testnet slot 82,533,577, a [cold index and restart](tools/apilab/reopen.py) with `ba6725396a66` passed 129 Blockfrost balance checks per network in `serve` and again in `run`. The first launch used a closed ledger with no history index. The second used the index of the first. Neither had a peer.

At the pinned Vector mainnet and testnet points, Marrow (`a82904a2d2b4`) matched all 33 available Ogmios 7.0.0 results per network. On each, the reference could not return the Conway genesis and closed the connection on five ledger queries. These six cases do not count as matches.

At Vector mainnet block 504,627, [the stock state and block checks](tools/apilab/values.py) gave independent expectations for the nonces, live stake distribution and reward calculation. Marrow (`5a04cbcd79ca`) matched all three. Dingo 0.103.3 matched the first two. Its reward reply used the Cardano supply of 45 billion instead of Vector's 3 billion. This changed the total and relative stake. The [Ogmios v7 implementation](https://github.com/CardanoSolutions/ogmios/blob/b3a830a1bf2fbfd0ce1fd0fb238aee2d73d7cdbe/server/src/Ogmios/Data/Ledger/Rewards.hs#L134-L140) also assumes Cardano's supply. Marrow uses the network genesis.

On a moving private chain, the [load test](tools/cluster/api_load.py) offered 14,400 requests to each API of `44d3c4e50a44`. Neither API gave a wrong or failed reply. The stock downstream received all 276 blocks of the measurement windows. The p95 delay from the stock producer to that downstream was 22 ms without readers, 19 ms with Ogmios and 22 ms with Blockfrost. This is one three-round trial, not a sustained rate comparison.

#### API speed

The [paired benchmark](tools/apilab/workload.py) ran both servers on the same two CPU threads, with the clients on two others. Vector mainnet stood still at block 504,627. Marrow (`ddf66b5f7098`) passed the [gate](#data-apis) on both APIs. It was faster than Dingo 0.103.3 on each of the 31 requests.

| API and mix | p95 Marrow | p95 Dingo | Ratio, at most 0.80 | Correct replies per second, at least 1.20 times | CPU per reply |
| --- | ---: | ---: | ---: | ---: | ---: |
| Ogmios, common | 0.341 ms | 0.847 ms | 0.40 | at least 1.74 times | 0.22 |
| Ogmios, large | 0.468 ms | 1.272 ms | 0.37 | at least 3.23 times | 0.29 |
| Blockfrost, common | 0.339 ms | 2.035 ms | 0.17 | at least 4.18 times | 0.16 |
| Blockfrost, large | 0.777 ms | 42.230 ms | 0.02 | 110 times | 0.03 |

The values are medians of four rounds. The last column is the ratio to Dingo. "At least" means that Marrow also passed the highest offered rate. Three steps ran again because other work used more than 10% of the server CPUs. The report keeps the void tries. This early point has a small ledger. The full-chain point and the release candidate need their own run.

The [fork comparison](tools/cluster/api_switch.py) used 100-slot epochs and 10 requests per second per reader. Both Marrow modes (`6155e1f972d6`) passed 66 checks each. The readers counted 2,513 correct replies, 63 unavailable reads and no stale or mixed reply. The stock node with external Ogmios passed 39 checks. Dingo 0.103.3 passed 42 of 50. Its address history gave `200 []` where the test expects `404`. Across the switch one Ogmios and four Blockfrost replies referred to an earlier chain. A client that held the old point received all 1,282 expected replies. The runs used different private chains and wait times. They do not give a speed ratio.

### A1 — Ogmios

Implement the [v7 contract](https://github.com/CardanoSolutions/ogmios/releases/tag/v7.0.0) over HTTP and WebSocket. Start with Vector tip, parameters, UTxOs and acquired state. Add chain sync, mempool, evaluation, submit, health and the remaining on-chain queries. Test real clients, session release, errors and rollback during a queued read. Publish a method matrix and pass both performance workloads.

### A2 — Blockfrost

Implement the [v0 on-chain routes](https://github.com/blockfrost/openapi/releases/tag/v0.1.93) under `/api/v0`. Start with blocks, transactions, addresses, assets and submit. Add accounts, pools, scripts, datums, epochs, governance, mempool and all remaining chain-derived routes. Check status codes, missing objects, units, field presence, ordering, pagination and counts. Rebuild the index from retained history while the relay runs. Compare with a clean build after rollbacks. Pass both speed workloads. Exclude hosted services such as IPFS and billing.

### P1 — Prove forging without production authority

After M6, compare leader decisions and candidate bodies without broadcasting. Use disposable identities on a private network. Have independent stock nodes validate and extend Marrow blocks. Test missed deadlines, clock drift, changing epochs, conflicting requests, process stops, lost signer state, key rotation and failover. Repeat on Vector testnet with its own credentials. Require an independent review of consensus, signing, isolation and recovery.

The [private leader test](tools/cluster/leadership.py) compares the stock CLI schedules through both Marrow sockets and the stock socket. Across five epochs, all three nodes saw the same 422 blocks at eligible slots, including after a stake change and forced restarts. The CLI computes the schedules, not Marrow. The [slot guard](pkg/forgeguard) records an unsigned intent and refuses a conflict after restart. Neither check proves that Marrow can produce a block.

A block production core ([`pkg/producer`](pkg/producer)), a [signer](pkg/signer) in its own program (`make signer`) and a [private test bench](tools/cluster/producer.py) exist for private networks. The relay does not use them, and the six public profiles refuse them. With a node patch that is not in this repository, the bench passed its eight checks and caught all 11 injected faults (`c40b809`).

The [unsigned reconstruction test](pkg/forgecheck) replayed a closed history and offered the recorded transactions in block order. It compared all four body segments, the size and the hash. It matched 35 Vector testnet bodies, 41 Prime testnet bodies and 53,511 Cardano preprod bodies. On Vector mainnet it matched every body with transactions from slot 19,806,001 through 41,493,598: 172,177 bodies with 226,633 transactions. A separate parser confirmed both counts. The preprod range included 89 blocks at chunk starts and one transaction that failed script execution. This checks admission and encoding. It does not show that a producer would choose these transactions or that another node would accept a new block.

### P2 — Qualify one Vector producer

Require A1, A2, P1 and the [producer safeguards](DESIGN.md#producer-safety). Review the evidence before a separate operator decision. Prove the old signer cannot act before enabling its replacement. Start with one producer. Observe acceptance, propagation, missed slots and competing blocks. Stop on uncertainty. Qualify each further network separately.

## Deployment is a separate decision

After the relay passes the functional gates, it can follow Vector mainnet outbound only. The observation may run during the speed tests only within the [quiet host limits](#genesis-sync). The seven days start at the first common live tip. This does not authorize a switch.

Before the first Vector mainnet relay switch, follow the live chain without serving production traffic for **at least seven days and three epoch changes**. Compare common points with an independent stock node. The [follow tool](tools/live/follow.py) runs both nodes outbound only, compares their chains, ledger states and mempools, and judges the record. In seven runs on private networks, with epochs of 100 slots, a fork, a restart and a kill, Marrow (`13770a0`) gave the same bytes as the stock node in all 119 state comparisons and adopted a block 5 ms earlier (median). It has not run on a live chain yet. Rehearse peer loss, restart and rollback in isolation. Resolve every unexpected difference. Keep a stock relay as the second path. Move one relay at a time only with operator approval.

If the candidate stalls, disagrees with the reference or misses its timing limits, remove it from service. Restore the stock binary and untouched volume. Check catch-up and peer health before resuming traffic. For a producer, fence the signer first. Never start the old producer merely because the new one stopped answering.

Later work includes db-sync certification, verified fast bootstrap and Linux arm64. Each needs its own evidence. None changes the v1.0 genesis requirement.
