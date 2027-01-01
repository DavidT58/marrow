#!/usr/bin/env python3
"""A private soak of `marrow run` as the relay of a stock network (M4, M5).

    soak.py --marrow PATH [--api] [--relay marrow|stock] [--cycles N] [--steady S] [--k K]
            [--offline-blocks B] [--max-rss-mb MB] [--seed N] [--keep DIR]

The network is cluster.py's outage network: private namespaces, loopback only, keys on a tmpfs,
the pinned cardano-node 10.5.3 and CLI, two block producers that also peer directly (the chain
goes on while the relay is down), the relay under test, a stock downstream whose only peer is
the relay and a stock reference node that follows the producers and serves nobody. No
transaction leaves the namespaces. --relay stock puts a stock node in the relay position: the
control of this harness.

The chain starts in Babbage, Conway begins at epoch 1, an epoch has 10 k / f slots (f = 0.5).
The harness delegates two stake keys to the two pools and funds four wallets. The stock CLI
builds payments, consolidations and native-asset mints from the relay's UTxO set and submits
them to the relay's socket.

Each cycle:
steady   at least S seconds, until a state at an epoch boundary was compared and a transaction
         submitted to the relay in the phase is confirmed (the producers ask a new connection for
         transactions only after 60 s), under load,
         with two slow downstreams: a ChainSync follower that asks for a header every 3 s and
         a BlockFetch reader with a tiny receive window. In odd cycles the reader reads
         512 B/s for 90 s or more and must get every range; in even ones it stops reading half
         way through a segment, and the relay may disconnect it.
offline  the relay stops (SIGINT in odd cycles, SIGTERM in even ones) until the chain is B
         blocks on (B >= 2 k + 1, default 4 k); the load goes to producer 1. It restarts with
         paced BlockFetch and is SIGKILLed half way through the catch-up.
load     SIGKILL under load, right after two submissions.
settle   the slow follower drains to the relay's tip; the downstream follows again.

After each SIGKILL the relay restarts without any peer (producer links down, downstream
stopped): it must answer, still have each block that it reported or announced (a switch between
two blocks of one height excepted) and hold the reference node's state. Then the peers return.

A state comparison is at one point of both nodes: block number, era, the whole UTxO set,
DebugNewEpochState, DebugChainDepState, stake snapshots and account state; the wallets'
outputs must also be those that the forged transactions give. Values must be equal; other CBOR
encodings of equal values are counted.

With --api (Marrow only) the relay also serves Ogmios and Blockfrost on loopback, and
soak_api.py compares their answers with the stock data while the relay runs: in the steady
phases, after the start, after each restart (first without peers, then caught up) and at the
end. Its report counts each answer by outcome.

Runtime: about 2 min of warm-up, then about S + 2 min a cycle (--cycles 12 --steady 600: about
2.5 h). stdout: one JSON report. --keep also gets the report, progress.json after each phase,
the relay's resource samples and the raw answers of a state difference. Exit status: 0 all
checks pass, 1 a check fails, 125 the harness fails.
"""

import argparse
import collections
import hashlib
import json
import mmap
import os
import random
import signal
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "state")]

import cluster  # noqa: E402  namespaces, genesis, pinned nodes, proxies and observers
import n2c  # noqa: E402  node-to-client queries
import peers  # noqa: E402
import utxo  # noqa: E402
import soak_api  # noqa: E402  the data API checks of --api

N2C_VERSION = 19  # the stock node and Marrow answer it in the forms of node 10.5.3
QUERIES = {"epoch": [1], "utxo": [7], "new_epoch_state": [12], "chain_dep_state": [13],
           "stake_snapshots": [20, []], "account_state": [29]}
F, MAGIC, CONWAY_EPOCH, DELAY = 0.5, 4242, 1, 0.02
ADA = 1_000_000
PAY_KEYS, STAKE_KEYS = 4, 2
FUNDING_OUTPUTS, FUNDING = 12, 2_000 * ADA
MAX_OUTPUTS = 30  # more wallet outputs than this: consolidate
TOKEN = "534f414b"  # the asset name "SOAK"
TX_EVERY, TX_RETRY = 3, 30
TX_DEADLINE = 240  # a node asks a new peer for transactions only after about 60 s
COMPARE_EVERY = 3
REFERENCE_STATES = 400  # the reference's answers at its latest tips
SLOW_PACE = 3.0  # seconds between the requests of the slow follower
CATCHUP_PACE = 0.25  # seconds per BlockFetch segment of the catch-up that is killed
RESTART_LIMIT, CATCHUP_LIMIT = 60, 120
DOWNSTREAM_LIMIT = 300  # the stock downstream backs off after each relay restart
TRICKLE_SECONDS = 90  # the trickling block reader reads at least so long, past any stall limit
FD_SLACK, RSS_SLACK_MB = 16, 128

CONFIG = "marrow check-config accepts the generated chain"
COMPLETE = "every cycle and the final checks completed"
UP = "the relay stays up and answers unless the harness stops it"
STOPPED = "the relay stops on SIGINT and SIGTERM"
FOLLOWS = "the relay and the downstream got each block of each steady phase within 5 s"
EQUAL = "every state comparison with the reference node is equal"
MODEL = "the wallets' outputs are those that the forged transactions give"
COMPARED = "each steady phase compared at least 3 states"
BOUNDARY = "each steady phase compared a state at an epoch boundary"
POINTS = "the state was compared after each catch-up, at each cycle end and at the end"
OFFLINE = "the chain went B blocks on while the relay was stopped"
RESUMED = "after each stop the relay resumes at least at the block where it stopped"
MID_CATCH_UP = "the catch-up kill came before the relay had all the missed blocks"
NO_LOSS = "after each SIGKILL the relay has each block that it reported or announced"
ALONE = "after each SIGKILL the relay answers without any peer, with the reference node's state"
CAUGHT_UP = "the relay catches up after each restart"
BUILT = "the CLI builds and the relay takes the transactions"
FORGED = "a stock producer forged every submitted transaction"
RELAYED = "each steady phase confirmed a transaction that was submitted to the relay in it"
FOLLOWER = "the slow follower saw a linked chain, rolled back at most k and reached the tip"
SLOW_READ = "the slow block readers got the forged bytes"
TRICKLE = "the relay served the trickling block reader every range without closing it"
DOWNSTREAM = "the stock downstream follows the relay again after each cycle"
TIPS = "at the end the relay, the downstream and the reference have one tip"
ROLLBACKS = "the relay and the downstream never rolled back more than k blocks"
REPLAY = "marrow replays the downstream's immutable blocks"
FD_GROWTH = "the relay's file descriptors do not grow"
MEMORY = "the relay's memory does not grow and stays below the limit"


class Stalled(Exception):
    """A step without which the run cannot go on."""


class State:
    """The answers of a node about one point of its chain."""

    def __init__(self, point, era, answers):
        self.slot, self.hash, self.block = point["slot"], point["hash"], point["block"]
        self.era, self.answers = era, answers
        self.epoch = n2c.decode(answers["epoch"])
        self.rows = utxo.from_cbor(answers["utxo"])

    def brief(self):
        rows = "".join(utxo.row_line(row) + "\n" for row in self.rows).encode()
        return {"block": self.block, "slot": self.slot, "hash": self.hash, "era": self.era,
                "epoch": self.epoch, "outputs": len(self.rows),
                "lovelace": sum(row[3] for row in self.rows),
                "utxo_blake2b": hashlib.blake2b(rows, digest_size=16).hexdigest()}


def client(path, magic):
    return n2c.Client(path, magic, timeout=60, version=N2C_VERSION)


def current_era(node):
    return n2c.ERAS[n2c.decode(node.query([0, [2, [1]]]))]  # QueryHardFork GetCurrentEra


def query_tip(node):
    slot, header_hash = n2c.decode(node.query([3]))  # GetChainPoint
    return {"slot": slot, "hash": header_hash.hex(),
            "block": n2c.decode(node.query([2]))[1]}  # GetChainBlockNo: [1, number]


def query_state(path, magic, at=None):
    """The State of the node on `path` at `at` (slot, hash) or at its tip; None when the node
    cannot acquire `at`."""
    with client(path, magic) as node:
        if at is not None:
            node.send(n2c.STATE_QUERY, [6, [at[0], bytes.fromhex(at[1])]])  # MsgReAcquire
            if n2c.decode(node.receive(n2c.STATE_QUERY)) != [1]:
                return None
        point, era = query_tip(node), current_era(node)
        return State(point, era, {name: node.current_cbor(era, request)
                                  for name, request in QUERIES.items()})


def first_difference(mine, theirs, path="$"):
    """Where two decoded CBOR values first differ, or None."""
    if type(mine) is type(theirs):
        if mine == theirs:
            return None
        if isinstance(mine, dict) and mine.keys() == theirs.keys():
            return next(filter(None, (first_difference(value, theirs[key], f"{path}[{key!r:.40}]")
                                      for key, value in mine.items())))
        if isinstance(mine, (list, tuple)) and len(mine) == len(theirs):
            return next(filter(None, (first_difference(a, b, f"{path}[{i}]")
                                      for i, (a, b) in enumerate(zip(mine, theirs)))))
    return f"{path}: {mine!r:.80} != {theirs!r:.80}"


def value_difference(mine, theirs):
    """Where two CBOR answers hold other values; None when only the encoding differs."""
    try:
        return first_difference(peers.decode(mine)[0], peers.decode(theirs)[0])
    except (TypeError, ValueError, peers.Truncated) as error:
        return f"not decoded ({error!r}): {len(mine)} and {len(theirs)} bytes"


def tip(observer):
    chain = observer.snapshot()
    return chain[-1] if chain else None


class Pacer:
    """The delays of a peers.Link that lets one BlockFetch segment through every
    CATCHUP_PACE seconds."""

    def __init__(self):
        self.next = 0.0

    def get(self, protocol, default):
        if protocol != peers.BLOCK_FETCH:
            return default
        self.next = max(self.next + CATCHUP_PACE, time.monotonic() + default)
        return self.next - time.monotonic()


class SlowFollower(peers.Observer):
    """A passive downstream: it asks the relay for a header every SLOW_PACE seconds (at full
    speed while `drain` is set) and checks that each header extends the one before."""

    def __init__(self, magic):
        super().__init__("slow-follower", ("127.0.0.1", cluster.RELAY_PORT), magic)
        self.drain = threading.Event()
        self.headers, self.unlinked = 0, []

    def forward(self, content):
        header = content[1][2]
        previous = peers.decode(header)[0][0][2]  # [[block, slot, previous, ...], signature]
        with self.lock:
            last = self.chain[-1]["hash"] if self.chain else None
        if last and (previous is None or previous.hex() != last):
            self.unlinked.append(peers.header_info(header)["slot"])
        super().forward(content)
        self.headers += 1
        if not self.drain.is_set():
            self.drain.wait(SLOW_PACE)


class Soak(cluster.Cluster):
    def __init__(self, args, run, stock, release, apex):
        super().__init__(args, run, stock, release, apex)
        self.rng = random.Random(args.seed)
        self.began = time.monotonic()
        self.phase, self.incarnation, self.relay_down = "warm-up", 1, False
        self.cycles, self.failures = [], []
        self.reference_states = collections.OrderedDict()  # header hash: State
        self.seen_tip, self.last_epoch, self.boundaries = None, 0, []
        self.comparisons, self.encodings = collections.Counter(), collections.Counter()
        self.epochs = set()  # of the compared states
        self.parsed = {}  # header hash: the transactions of the block
        self.wallets = {}  # address in hex: (address, signing key file)
        self.pending, self.txs, self.latencies = {}, collections.Counter(), []
        self.relay_confirmed = 0.0  # when the newest confirmed transaction of the relay was sent
        self.relay_started = 0.0  # when its last incarnation started
        self.failed_in_a_row, self.last_tx_error = 0, None
        self.due = collections.defaultdict(float)  # periodic job: when it runs next
        self.samples, self.follower = [], None
        self.stopped = threading.Event()  # ends the resource sampler
        self.api = soak_api.Apis(self) if args.api else None

    # Checks and diagnostics

    def verdict(self, name, ok, detail=None):
        self.verdicts[name] = self.verdicts.get(name, True) and bool(ok)
        if not ok:
            text = json.dumps(detail, default=str)[:3000]
            if len(self.failures) < 40:
                self.failures.append(
                    {"at_s": round(time.monotonic() - self.began, 1), "cycle": len(self.cycles),
                     "phase": self.phase, "check": name, "detail": text})
            cluster.log(f"FAIL: {name}: {text[:1000]}")
        return bool(ok)

    def diagnose(self):
        log = self.nodes["relay"].log
        lines = log.read_text(errors="replace").splitlines()[-15:] if log.is_file() else []
        return {"tips": {name: [t["block"], t["slot"]] for name, observer in self.observers.items()
                         if (t := tip(observer))},
                "relay_down": self.relay_down, "pending_txs": len(self.pending),
                "relay_log": [line[:300] for line in lines]}

    def must(self, check, ok, what):
        if not ok:
            self.verdict(check, False, {"not reached": what, **self.diagnose()})
            raise Stalled(what)

    def save(self):
        """The progress so far, for a run that does not reach its end."""
        if self.args.keep:
            folder = self.args.keep.resolve()
            folder.mkdir(parents=True, exist_ok=True)
            partial = folder / "progress.json.partial"
            partial.write_text(json.dumps(
                {**self.summary(), "checks": self.verdicts}, indent=1, default=str) + "\n")
            os.replace(partial, folder / "progress.json")

    # The network

    def prepare_marrow(self):
        super().prepare_marrow()
        if threads := os.environ.get("BLOOD_THREADS"):  # the shared build hosts limit each run
            self.marrow_env["BLOOD_THREADS"] = threads

    def run_argv(self, binary, name, port, config, topology):
        argv = super().run_argv(binary, name, port, config, topology)
        return argv + self.api.flags if self.api and binary == self.marrow_bin else argv

    def check_alive(self):
        for name, node in self.nodes.items():
            if name == "relay" and self.relay_down:
                continue
            if (status := node.process.poll()) is not None:
                raise cluster.NodeExit(name, status)

    def in_step(self, name):
        chain = self.observers[name].snapshot()
        return bool(chain) and cluster.follows(
            cluster.relation(chain, self.observers["reference"].snapshot()))

    def follows_since(self, name, since):
        """`name` is in step with the reference and holds a block that was forged after `since`:
        it got that block over a connection that it made after then."""
        newest = tip(self.observers[name])
        forged = newest and self.observers["reference"].adopted.get(newest["hash"])
        return bool(forged) and forged[0] > since and self.in_step(name)

    def relay_links(self):
        return [link for name in self.producers for link in self.links[name]]

    def stop_relay(self, signum):
        """Send `signum`: (the exit status, None if it did not stop within 30 s; seconds)."""
        self.relay_down = True
        process, began = self.nodes["relay"].process, time.monotonic()
        process.send_signal(signum)
        try:
            status = process.wait(timeout=30)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
            status = None
        return status, round(time.monotonic() - began, 2)

    def graceful_stop(self, signum):
        status, seconds = self.stop_relay(signum)
        self.verdict(STOPPED, status == 0 if self.args.relay == "marrow" else status is not None,
                     {"signal": signum.name, "status": status})
        return seconds

    def start_relay(self):
        node = self.nodes["relay"]
        self.incarnation += 1
        folder = self.run / f"relay-{self.incarnation}"  # cluster.keep copies each log
        folder.mkdir()
        node.log = folder / "node.log"
        self.relay_started = time.monotonic()
        node.start()
        self.listening("relay", cluster.RELAY_PORT)
        self.relay_down = False

    def relay_tip(self):
        with client(self.socket("relay"), self.args.magic) as node:
            return query_tip(node)

    def poll(self, ask, ready=lambda answer: True):
        """The first answer of `ask` that `ready` accepts, asked every 5 ms; None after
        RESTART_LIMIT seconds."""
        deadline = time.monotonic() + RESTART_LIMIT
        while time.monotonic() < deadline:
            self.check_alive()
            try:
                if (answer := ask()) is not None and ready(answer):
                    return answer
            except (OSError, utxo.Bad, ValueError, IndexError):
                pass
            time.sleep(0.005)
        return None

    def follow_anew(self, last):
        """The relay's chain up to the block `last`, followed from origin."""
        observer = peers.Observer("restarted", ("127.0.0.1", cluster.RELAY_PORT), self.args.magic)
        observer.start()
        self.until(lambda: (tip(observer) or {}).get("hash") == last, RESTART_LIMIT,
                   "the restarted relay serves its chain")
        observer.stop()
        return observer.snapshot()

    # The loop

    def every(self, job, seconds):
        """Whether the periodic `job` is due; it is then due again `seconds` later."""
        now = time.monotonic()
        if now < self.due[job]:
            return False
        self.due[job] = now + seconds
        return True

    def tick(self, load, observe):
        self.check_alive()
        self.capture_reference()
        if self.every("scan", 0.5):
            self.scan()
        if load and self.every("transaction", TX_EVERY):
            self.load_tx(load)
        if observe and self.every("comparison", COMPARE_EVERY):
            self.compare(self.phase)
        if not self.relay_down:
            self.compare_boundaries()
            if self.api:
                self.api.tick()
        if self.every("progress", 30):
            blocks = {name: (tip(self.observers[name]) or {}).get("block")
                      for name in ("relay", "reference")}
            sample = self.samples[-1] if self.samples else {}
            cluster.log(
                f"soak {time.monotonic() - self.began:.0f} s, cycle {len(self.cycles)} "
                f"{self.phase}: relay block {blocks['relay']}, reference {blocks['reference']}, "
                f"pending {len(self.pending)}, comparisons {sum(self.comparisons.values())}, "
                f"failures {len(self.failures)}, relay {sample.get('rss')} MB "
                f"{sample.get('fds')} fds" + (f", {self.api.brief()}" if self.api else ""))

    def until(self, ready, limit, what=None, load=None, observe=False):
        """Run until `ready` holds: its result, or a false one after `limit` seconds."""
        deadline = time.monotonic() + limit
        while True:
            self.tick(load, observe)
            if result := ready():
                return result
            if time.monotonic() >= deadline:
                if what:
                    cluster.log(f"not within {limit:.0f} s: {what}: "
                                f"{json.dumps(self.diagnose())[:3000]}")
                return result
            time.sleep(0.1)

    # State comparison

    def capture_reference(self):
        """Keep the reference's answers at each new tip, and note the first of each epoch."""
        newest = tip(self.observers["reference"])
        if not newest or newest["hash"] == self.seen_tip:
            return
        state = query_state(self.socket("reference"), self.args.magic)
        self.seen_tip = newest["hash"]
        self.reference_states[state.hash] = state
        if len(self.reference_states) > REFERENCE_STATES:
            self.reference_states.popitem(last=False)
        if state.epoch > self.last_epoch:
            self.last_epoch = state.epoch
            self.boundaries.append((state, time.monotonic()))

    def compare(self, label):
        """Compare the relay's tip with the reference at the same point; None when the relay
        is down or the reference does not have its tip."""
        if self.relay_down:
            return None
        try:
            mine = query_state(self.socket("relay"), self.args.magic)
        except (OSError, utxo.Bad, ValueError, IndexError) as error:
            self.verdict(EQUAL, False, {"compare": label, "relay query": str(error)})
            return None
        return self.judge(mine, label)

    def compare_now(self, label):
        """A comparison that must happen: retried while the reference lacks the relay's tip."""
        result = self.until(lambda: self.compare(label), 30, f"a state comparison ({label})")
        self.verdict(POINTS, result, label)
        return result

    def judge(self, mine, label):
        theirs = self.reference_states.get(mine.hash) or query_state(
            self.socket("reference"), self.args.magic, (mine.slot, mine.hash))
        if theirs is None:
            self.comparisons["uncomparable"] += 1
            return None
        found = {}
        if (mine.block, mine.era) != (theirs.block, theirs.era):
            found["tip"] = [[mine.block, mine.era], [theirs.block, theirs.era]]
        for name, answer in mine.answers.items():
            other = theirs.answers[name]
            if answer == other:
                continue
            if name == "utxo":
                difference = mine.rows != theirs.rows and utxo.compare(mine.rows, theirs.rows)[::2]
            else:
                difference = value_difference(answer, other)
            if difference:
                found[name] = difference
                self.keep_answers(name, answer, other)
            else:
                self.encodings[name] += 1
        self.comparisons[label] += 1
        self.epochs.add(mine.epoch)
        self.verdict(EQUAL, not found,
                     {"compare": label, "at": mine.brief(), "differences": found})
        if (model := self.wallet_model(mine.hash)) is None:
            self.comparisons["without_model"] += 1
        else:
            held = {row for row in mine.rows if row[2] in self.wallets}
            self.verdict(MODEL, held == model, {
                "compare": label, "at": mine.brief(), "only_in_relay": sorted(held - model)[:3],
                "only_in_blocks": sorted(model - held)[:3]})
        return {**mine.brief(), "equal": not found}

    def keep_answers(self, name, mine, theirs):
        """The raw answers of the first difference of a query, for its diagnosis."""
        if self.args.keep:
            folder = self.args.keep.resolve() / "differences" / name
            if not folder.exists():
                folder.mkdir(parents=True)
                (folder / "relay.cbor").write_bytes(mine)
                (folder / "reference.cbor").write_bytes(theirs)

    def judge_ancestor(self, mine):
        """Compare at the newest of the relay's last k blocks that the reference had as tip."""
        for state in reversed(self.reference_states.values()):
            if 0 <= mine.block - state.block <= self.args.k:
                point = (state.slot, state.hash)
                if older := query_state(self.socket("relay"), self.args.magic, point):
                    return self.judge(older, "alone")
        return None

    def compare_boundaries(self):
        """The reference's first state of each epoch, while the relay has it as one of its
        last k blocks."""
        for entry in list(self.boundaries):
            state, found_at = entry
            try:
                mine = query_state(self.socket("relay"), self.args.magic, (state.slot, state.hash))
            except (OSError, utxo.Bad, ValueError, IndexError) as error:
                self.verdict(EQUAL, False, {"compare": "boundary", "relay query": str(error)})
                return
            if mine is not None:
                self.judge(mine, "boundary")
            elif time.monotonic() - found_at < 30:
                continue
            else:
                self.comparisons["boundary_not_on_relay"] += 1
            self.boundaries.remove(entry)

    def wallet_model(self, header_hash):
        """The wallets' outputs that the forged blocks up to `header_hash` give."""
        observer = self.observers["reference"]
        chain = observer.snapshot()
        end = next((i for i in range(len(chain) - 1, -1, -1) if chain[i]["hash"] == header_hash),
                   None)
        if end is None or not self.wallets:
            return None
        unspent = {}
        for facts in chain[:end + 1]:
            for txid, inputs, outputs in self.transactions(facts["hash"]):
                for spent in inputs:
                    unspent.pop(spent, None)
                for index, output in enumerate(outputs):
                    if output[0] in self.wallets:
                        unspent[txid, index] = output
        return {(*key, *output) for key, output in unspent.items()}

    def transactions(self, header_hash):
        """(txid, inputs, outputs) of a block that the reference node had, parsed once."""
        if (found := self.parsed.get(header_hash)) is None:
            wire = self.observers["reference"].wire[header_hash]
            found = self.parsed[header_hash] = list(utxo.block_transactions(wire))
        return found

    # Transactions

    def utxo_rows(self, node):
        with client(self.socket(node), self.args.magic) as connection:
            era = current_era(connection)
            return utxo.from_cbor(connection.current_cbor(era, QUERIES["utxo"]))

    def prepare_load(self):
        """Two stake keys delegated to the two pools and four funded wallets, made with the
        stock CLI and submitted to the relay."""
        folder = self.run / "soak"
        folder.mkdir()
        net = ["--testnet-magic", self.args.magic]
        stakes = [folder / f"stake{i}" for i in range(STAKE_KEYS)]
        for stem in stakes:
            self.cli("conway", "stake-address", "key-gen", "--verification-key-file",
                     f"{stem}.vkey", "--signing-key-file", f"{stem}.skey")
        wallets = []
        for i in range(PAY_KEYS):
            stem = folder / f"wallet{i}"
            self.cli("conway", "address", "key-gen", "--verification-key-file", f"{stem}.vkey",
                     "--signing-key-file", f"{stem}.skey")
            address = self.cli("conway", "address", "build", "--payment-verification-key-file",
                               f"{stem}.vkey", "--stake-verification-key-file",
                               f"{stakes[i % STAKE_KEYS]}.vkey", *net).strip()
            wallets.append((address, f"{stem}.skey"))
        self.wallets = {utxo.address_bytes(a).hex(): (a, key) for a, key in wallets}
        self.policy_key = wallets[0][1]
        policy_hash = self.cli("conway", "address", "key-hash", "--payment-verification-key-file",
                               folder / "wallet0.vkey").strip()
        self.policy_script = folder / "policy.script"
        self.policy_script.write_text(json.dumps({"type": "sig", "keyHash": policy_hash}))
        self.policy = self.cli("hash", "script", "--script-file", self.policy_script).strip()

        keys = self.run / "testnet/utxo-keys/utxo1"
        genesis = self.cli("conway", "address", "build", "--payment-verification-key-file",
                           keys / "utxo.vkey", *net).strip()
        genesis_hex = utxo.address_bytes(genesis).hex()
        source = max((r for r in self.utxo_rows("relay") if r[2] == genesis_hex),
                     key=lambda row: row[3])
        deposit = json.loads(self.genesis["shelley"][0].read_bytes())["protocolParams"][
            "keyDeposit"]
        pools = {name: pool for pool, name in self.pools.items()}
        certificates = []
        for stem, producer in zip(stakes, self.producers):
            for kind, extra in (("registration", ["--key-reg-deposit-amt", deposit]),
                                ("stake-delegation", ["--stake-pool-id", pools[producer]])):
                out = f"{stem}-{kind}.cert"
                self.cli("conway", "stake-address", f"{kind}-certificate",
                         "--stake-verification-key-file", f"{stem}.vkey", *extra,
                         "--out-file", out)
                certificates += ["--certificate-file", out]
        outputs = [f"{wallets[i % PAY_KEYS][0]}+{FUNDING}" for i in range(FUNDING_OUTPUTS)]
        try:
            txid = self.make_tx("relay", [source], outputs, genesis,
                                [keys / "utxo.skey", *(f"{s}.skey" for s in stakes)],
                                [*certificates, "--witness-override", "3"])
        except cluster.Failure as error:
            self.must(BUILT, False, f"the funding transaction: {error}")
        forged = self.until(lambda: txid not in self.pending, TX_DEADLINE,
                            "the funding transaction is forged")
        self.must(FORGED, forged and not self.txs["lost"], "the funding transaction is forged")

    def make_tx(self, target, spend, outputs, change, keys, extra=()):
        """Build with the stock CLI from `target`'s view, sign and submit to `target`."""
        self.txs["made"] += 1
        stem = self.run / "soak" / f"tx{self.txs['made']}"
        net = ["--testnet-magic", self.args.magic]
        self.cli("conway", "transaction", "build", *net, "--socket-path", self.socket(target),
                 *(a for row in spend for a in ("--tx-in", f"{row[0]}#{row[1]}")),
                 *(a for out in outputs for a in ("--tx-out", out)),
                 "--change-address", change, *extra, "--out-file", f"{stem}.body")
        signed = f"{stem}.signed"
        self.cli("conway", "transaction", "sign", "--tx-body-file", f"{stem}.body",
                 *(a for key in keys for a in ("--signing-key-file", key)), *net,
                 "--out-file", signed)
        txid = self.cli("conway", "transaction", "txid", "--tx-file", signed,
                        "--output-text").strip()
        txid = json.loads(txid)["txhash"] if txid.startswith("{") else txid
        if error := self.submit_tx(target, signed):
            raise cluster.Failure(f"{target} refused {txid}: {error}")
        now = time.monotonic()
        self.pending[txid] = {"inputs": {row[:2] for row in spend}, "at": now, "sent": now,
                              "to": target, "file": signed}
        self.txs["submitted"] += 1
        self.txs[f"to_{target}"] += 1
        return txid

    def submit_tx(self, target, signed):
        """None, or why `target` refused the transaction."""
        try:
            self.cli("conway", "transaction", "submit", "--tx-file", signed, "--socket-path",
                     self.socket(target), "--testnet-magic", self.args.magic)
        except cluster.Failure as error:
            return str(error)[-1000:]
        return None

    def load_tx(self, target):
        """One transaction from wallet outputs that `target` has and no pending one spends."""
        if target == "relay" and self.relay_down:
            return
        try:
            locked = {spent for entry in self.pending.values() for spent in entry["inputs"]}
            rows = [r for r in self.utxo_rows(target)
                    if r[2] in self.wallets and r[:2] not in locked]
            if not rows:
                self.txs["no_free_output"] += 1
                return
            self.spend(target, rows)
            self.failed_in_a_row = 0
        except (cluster.Failure, OSError, utxo.Bad, ValueError, IndexError,
                subprocess.TimeoutExpired) as error:
            self.txs["build_or_submit_failed"] += 1
            self.failed_in_a_row += 1
            self.last_tx_error = str(error)[:1000]
            cluster.log(f"transaction through {target} failed: {self.last_tx_error}")
        self.verdict(BUILT, self.failed_in_a_row < 5,
                     {"target": target, "error": self.last_tx_error})

    def spend(self, target, rows):
        """A payment from one output, every sixth time with a mint; a consolidation when there
        are many outputs or none is large."""
        large = [r for r in rows if r[3] >= 20 * ADA]
        if len(rows) > MAX_OUTPUTS or not large:
            owner = collections.Counter(r[2] for r in rows).most_common(1)[0][0]
            address, key = self.wallets[owner]
            self.make_tx(target, [r for r in rows if r[2] == owner][:12], [], address, [key])
            self.txs["consolidations"] += 1
            return
        spend = self.rng.choice(large)
        address, key = self.wallets[spend[2]]
        receiver = self.rng.choice(list(self.wallets.values()))[0]
        if self.txs["made"] % 6 == 3:
            token = f"100 {self.policy}.{TOKEN}"
            self.make_tx(target, [spend], [f"{receiver}+{3 * ADA}+{token}"], address,
                         {key, self.policy_key},
                         ["--mint", token, "--mint-script-file", self.policy_script])
            self.txs["mints"] += 1
            return
        amount = self.rng.randrange(2 * ADA, max(3 * ADA, spend[3] // 3))
        self.make_tx(target, [spend], [f"{receiver}+{amount}"], address, [key])
        self.txs["payments"] += 1

    def scan(self):
        """Retire the transactions k blocks deep in the reference's chain, submit again those
        that are not forged, fail those past their deadline."""
        if not self.pending:
            return
        depth = {txid: i
                 for i, facts in enumerate(reversed(self.observers["reference"].snapshot()[-600:]))
                 for txid in facts["txs"]}
        now = time.monotonic()
        for txid, entry in list(self.pending.items()):
            if (found := depth.get(txid)) is not None:
                entry.setdefault("forged_after", now - entry["at"])
                if found >= self.args.k:
                    self.latencies.append(entry["forged_after"])
                    self.txs[f"forged_to_{entry['to']}"] += 1
                    if entry["to"] == "relay":
                        self.relay_confirmed = max(self.relay_confirmed, entry["at"])
                    del self.pending[txid]
            elif now - entry["at"] > TX_DEADLINE:
                del self.pending[txid]
                self.txs["lost"] += 1
                self.verdict(FORGED, False, {"txid": txid, "submitted_to": entry["to"],
                                             "age_s": round(now - entry["at"])})
            elif now - entry["sent"] > TX_RETRY and not (entry["to"] == "relay"
                                                          and self.relay_down):
                self.resubmit(txid, entry)

    def resubmit(self, txid, entry):
        """What a wallet does for a transaction that no block has. A refusal means that it is
        known or that its block arrived meanwhile.

        A block that loses its slot takes its transactions with it: the nodes that had adopted it
        dropped them from their pools. A node that never had it keeps them, but announced them
        already. If a producer had the transaction, it goes in once more through the reference."""
        entry["sent"] = time.monotonic()
        self.txs["resubmitted"] += 1
        if self.submit_tx(entry["to"], entry["file"]):
            self.txs["resubmission_refused"] += 1
            if not entry.get("block_lost") and self.producer_had(txid):
                entry["block_lost"] = True
                self.txs["block_lost"] += 1
                self.submit_tx("reference", entry["file"])

    def producer_had(self, txid):
        """Whether the log of a stock producer says that its pool took the transaction."""
        taken = b'"kind":"TraceMempoolAddedTx"'
        for name in self.producers:
            with open(self.nodes[name].log, "rb") as log, \
                    mmap.mmap(log.fileno(), 0, access=mmap.ACCESS_READ) as text:
                at = text.find(f'"tx":{{"txid":"{txid[:8]}"}}'.encode())
                while at >= 0:
                    if taken in text[text.rfind(b"\n", 0, at) + 1:at]:
                        return True
                    at = text.find(f'"tx":{{"txid":"{txid[:8]}"}}'.encode(), at + 1)
        return False

    # Cycles

    def start_up(self):
        conway = self.args.conway_epoch * self.args.epoch
        began = max(cluster.TX_AFTER, conway + 2)

        def ready():
            # The first Conway slot need not have a block. Wait until the
            # relay cannot roll back into Babbage during the funding build.
            if time.time() - self.start < began:
                return False
            chain = self.observers["relay"].snapshot()
            if len(chain) <= self.args.k or chain[-self.args.k - 1]["slot"] < conway:
                return False
            if not self.in_step("relay") or not self.in_step("reader"):
                return False
            with client(self.socket("relay"), self.args.magic) as node:
                return current_era(node) == "Conway"
        self.must(COMPLETE, self.until(ready, began + 120, "warm-up"), "warm-up")

    def cycle(self, number):
        record = {"cycle": number, "epochs": [self.last_epoch]}
        self.cycles.append(record)
        for run_phase in (self.steady, self.offline, self.kill_under_load, self.settle):
            run_phase(record)
            self.save()

    def start_reader(self, number):
        """A BlockFetch downstream with a tiny window that asks for blocks at least k deep. It
        reads 512 B/s in odd cycles, half a segment and then nothing in even ones."""
        chain = self.observers["relay"].snapshot()
        part = chain[max(0, len(chain) - self.args.k - 31):len(chain) - self.args.k]
        blocks = [self.observers["reference"].wire[b["hash"]] for b in part]
        points = [list(cluster.chain_point(b)) for b in (part[0], part[-1])]
        reader = peers.SlowReader(cluster.RELAY_PORT, self.args.magic, points, blocks,
                                  4_000_000 // sum(map(len, blocks)) + 1, 512 if number % 2 else 0)
        reader.start()
        return reader

    def stop_reader(self, reader):
        reader.drain.set()
        self.until(lambda: reader.batches + reader.refused >= reader.copies
                   or not reader.is_alive(), 60, "the slow block reader drains")
        reader.stopping.set()
        reader.join(15)
        report = {**reader.report(), "ranges": reader.copies}
        complete = report["answered_ranges"] == reader.copies
        self.verdict(SLOW_READ, not report["mismatched"] and not report["error"]
                     and (complete or report["closed_by_relay"]), report)
        if reader.rate:  # it is slow but it reads: only one that stops may be disconnected
            self.verdict(TRICKLE, complete and not report["closed_by_relay"], report)
        return report

    def steady(self, record):
        self.phase = "steady"
        reader = self.start_reader(record["cycle"])
        window = max(self.args.steady, TRICKLE_SECONDS) if reader.rate else self.args.steady
        self.boundaries.clear()  # only a boundary of this phase counts
        compared, txs = self.comparisons.copy(), self.txs.copy()
        began = time.monotonic()
        if self.api:
            self.api.begin_steady()

        def done():
            return (time.monotonic() - began >= window
                    and self.comparisons["boundary"] > compared["boundary"]
                    and self.relay_confirmed >= began)
        self.until(done, window + self.args.epoch + TX_DEADLINE, "a steady phase", load="relay",
                   observe=True)
        api = self.api and self.api.end_steady()
        self.verdict(BOUNDARY, self.comparisons["boundary"] > compared["boundary"],
                     "no state at an epoch boundary compared")
        self.verdict(RELAYED, self.relay_confirmed >= began,
                     "no transaction that was submitted to the relay in this phase is confirmed")
        ended = time.monotonic()
        report = record["steady"] = {
            "seconds": round(ended - began, 1),
            "comparisons": self.comparisons["steady"] - compared["steady"],
            "transactions": self.txs["submitted"] - txs["submitted"],
            "confirmed_through_relay": self.txs["forged_to_relay"] - txs["forged_to_relay"]}
        if api:
            report["api"] = api
        report["slow_block_reader"] = self.stop_reader(reader)
        relayed, served, missing = self.delays_of(began, ended - 5)
        report.update(blocks=len(relayed), missed=missing,
                      forged_to_relay_ms=cluster.spread(relayed),
                      relay_to_downstream_ms=cluster.spread(served))
        self.verdict(FOLLOWS, relayed and not missing
                     and max(ms for ms, _ in relayed + served) < 5000, report)
        self.verdict(COMPARED, report["comparisons"] >= 3, report["comparisons"])

    def offline(self, record):
        self.phase = "offline"
        reference = self.observers["reference"]
        base = tip(reference)["block"]
        stopped_at = tip(self.observers["relay"])["block"]
        signum = signal.SIGINT if record["cycle"] % 2 else signal.SIGTERM
        seconds = self.graceful_stop(signum)
        self.verdict(OFFLINE, self.until(
            lambda: tip(reference)["block"] >= base + self.args.offline_blocks,
            self.args.offline_blocks / F * 3 + 60, "the chain goes on without the relay",
            load="producer1"), "the chain did not go on")
        missed = tip(reference)["block"] - base
        for link in self.relay_links():
            link.delays = Pacer()
        self.start_relay()
        first = self.poll(self.relay_tip)
        self.must(CAUGHT_UP, first, "the restarted relay answers")
        self.verdict(RESUMED, first["block"] >= stopped_at,
                     {"stopped at block": stopped_at, "first answer": first})
        claim = self.poll(self.relay_tip, lambda answer: answer["block"] >= base + missed // 2)
        self.must(CAUGHT_UP, claim, "half of the missed blocks")
        self.stop_relay(signal.SIGKILL)
        record["offline"] = {"signal": signum.name, "stop_s": seconds, "missed_blocks": missed,
                             "killed_after_blocks": claim["block"] - base}
        self.verdict(MID_CATCH_UP, claim["block"] < base + missed, record["offline"])
        self.recover("catch-up", record["offline"], claim)

    def kill_under_load(self, record):
        self.phase = "load"
        self.until(lambda: False, self.rng.uniform(5, 10), load="relay", observe=True)
        self.compare("before_kill")
        self.load_tx("relay")
        self.load_tx("relay")
        time.sleep(self.rng.uniform(0, 1.5))
        claim = self.poll(self.relay_tip)
        self.must(UP, claim, "the relay answers under load")
        self.stop_relay(signal.SIGKILL)
        record["load_kill"] = {"reported_block": claim["block"],
                               "pending_transactions": len(self.pending)}
        self.recover("under load", record["load_kill"], claim)

    def recover(self, label, record, reported):
        """After a SIGKILL: restart without any peer (producer links down, downstream stopped),
        check what survived and the state, then let the peers return and catch up."""
        time.sleep(0.5)  # the observer reads what the relay had sent
        before = self.observers["relay"].snapshot()
        downstream = self.nodes["reader"].process
        for link in self.relay_links():
            link.down()
        downstream.send_signal(signal.SIGSTOP)
        try:
            began = time.monotonic()
            self.start_relay()
            mine = self.poll(lambda: query_state(self.socket("relay"), self.args.magic))
            self.must(ALONE, mine, f"a state within {RESTART_LIMIT} s without peers ({label})")
            record["restart_s"] = round(time.monotonic() - began, 2)
            record["restarted_at"] = mine.brief()
            self.judge_survivors(label, record, before, reported, self.follow_anew(mine.hash))
            compared = self.judge(mine, "alone") or self.judge_ancestor(mine)
            self.verdict(ALONE, compared and compared["equal"],
                         {"after": label, "compared": compared})
            if self.api:
                self.api.ready(f"alone after the {label} kill",
                               {"slot": mine.slot, "hash": mine.hash, "block": mine.block})
        finally:
            downstream.send_signal(signal.SIGCONT)
        for link in self.relay_links():
            link.delays = {}
            link.up()
        up = time.monotonic()
        for txid, entry in self.pending.items():
            if entry["to"] == "relay" and "forged_after" not in entry:
                self.resubmit(txid, entry)
        self.verdict(CAUGHT_UP, self.until(
            lambda: self.follows_since("relay", up), CATCHUP_LIMIT,
            f"the relay catches up after the {label} kill", observe=True), label)
        record["caught_up_s"] = round(time.monotonic() - up, 2)
        record["caught_up"] = self.compare_now("caught_up")
        if self.api:
            self.api.ready(f"caught up after the {label} kill")

    def judge_survivors(self, label, record, before, reported, chain):
        """`before`: what the relay had announced; `reported`: a tip that it had answered;
        `chain`: what it serves after the restart. Only a switch between two blocks of one
        height may make a block of the first two missing."""
        held = {b["hash"] for b in chain}
        lost = len(before) - cluster.common_prefix(before, chain)
        parent = next((c[i - 1]["hash"] for c in (before, self.observers["reference"].snapshot())
                       for i in range(len(c) - 1, 0, -1) if c[i]["hash"] == reported["hash"]), None)
        record["announced_blocks_lost"] = lost
        self.verdict(NO_LOSS,
                     (lost == 0 or lost == 1 and len(chain) >= len(before))
                     and (reported["hash"] in held
                          or parent in held and chain[-1]["block"] >= reported["block"]),
                     {"after": label, "reported": reported, "announced_blocks_lost": lost,
                      "announced_tip": before[-1], "restarted_tip": chain[-1] if chain else None})

    def settle(self, record):
        self.phase = "settle"
        follower, relay = self.follower, self.observers["relay"]
        record["slow_follower_lag_blocks"] = (tip(relay)["block"]
                                              - (tip(follower) or {}).get("block", 0))
        follower.drain.set()
        reached = self.until(
            lambda: (tip(follower) or {}).get("hash") == tip(relay)["hash"], 60,
            "the slow follower reaches the relay's tip")
        follower.drain.clear()
        deepest = max(follower.rollbacks, default=0)
        self.verdict(FOLLOWER, reached and not follower.unlinked and deepest <= self.args.k,
                     {"reached": reached, "unlinked_slots": follower.unlinked[:5],
                      "deepest_rollback": deepest})
        began = time.monotonic()
        followed = self.until(lambda: self.follows_since("reader", self.relay_started),
                              DOWNSTREAM_LIMIT, "the downstream follows again")
        record["downstream_wait_s"] = round(time.monotonic() - began, 1)
        self.verdict(DOWNSTREAM, followed, record["downstream_wait_s"])
        record["cycle_end"] = self.compare_now("cycle_end")
        record["epochs"].append(self.last_epoch)

    def finish(self):
        self.phase = "drain"
        self.verdict(FORGED, self.until(lambda: not self.pending, TX_DEADLINE + 10,
                                        "the pending transactions are forged"), len(self.pending))
        self.compare_now("final")
        self.quiesce()
        ends = {name: self.observers[name] for name in ("relay", "reader", "reference")}
        self.verdict(TIPS, self.until(
            lambda: len({(tip(o) or {}).get("hash") for o in ends.values()}) == 1, 60,
            "all tips agree"), {name: tip(o) for name, o in ends.items()})
        if self.api:
            self.api.ready("end", self.relay_tip())
        self.served()
        for name in ("relay", "reader"):
            deepest = max(self.observers[name].rollbacks, default=0)
            self.verdict(ROLLBACKS, deepest <= self.args.k, {name: deepest})

    # Resources and report

    def sample(self):
        """RSS, peak RSS, file descriptors and threads of the relay, every second."""
        while not self.stopped.wait(1.0):
            process = self.nodes["relay"].process
            if self.relay_down:
                continue
            try:
                text = Path(f"/proc/{process.pid}/status").read_text()
                status = dict(line.split(":", 1) for line in text.splitlines())
                self.samples.append({
                    "at_s": round(time.monotonic() - self.began, 1),
                    "incarnation": self.incarnation, "cycle": len(self.cycles),
                    "phase": self.phase, "rss": int(status["VmRSS"].split()[0]) // 1024,
                    "hwm": int(status["VmHWM"].split()[0]) // 1024,
                    "fds": len(os.listdir(f"/proc/{process.pid}/fd")),
                    "threads": int(status["Threads"])})
            except (OSError, KeyError):
                continue  # the process just ended

    def resources(self):
        """The relay's RSS and file descriptors by incarnation and steady phase; what grew."""
        samples = list(self.samples)
        incarnations, cycles = collections.defaultdict(list), collections.defaultdict(list)
        for row in samples:
            incarnations[row["incarnation"]].append(row)
            if row["phase"] == "steady":
                cycles[row["cycle"]].append(row)
        entries, grew = [], {"fds": [], "rss": []}
        for number, rows in incarnations.items():
            entry = {"incarnation": number, "seconds": len(rows),
                     "rss_mb": [rows[0]["rss"], rows[-1]["rss"]],
                     "peak_rss_mb": max(s["hwm"] for s in rows),
                     "fds": [rows[0]["fds"], rows[-1]["fds"]],
                     "threads": max(s["threads"] for s in rows)}
            steady = [s for s in rows if s["phase"] == "steady"]
            if len(steady) >= 40:  # the medians of its first and last quarter
                parts = steady[:len(steady) // 4], steady[-(len(steady) // 4):]
                fds, rss = ([statistics.median(s[field] for s in part) for part in parts]
                            for field in ("fds", "rss"))
                entry["steady"] = {"seconds": len(steady), "median_fds": fds, "median_rss_mb": rss}
                if fds[1] - fds[0] > FD_SLACK:
                    grew["fds"].append(number)
                if rss[1] > 1.5 * rss[0] + RSS_SLACK_MB:
                    grew["rss"].append(number)
            entries.append(entry)
        return {"incarnations": entries, "grew": grew,
                "steady_by_cycle": [
                    {"cycle": number, "median_fds": statistics.median(s["fds"] for s in rows),
                     "peak_rss_mb": max(s["rss"] for s in rows)}
                    for number, rows in cycles.items()],
                "peak_rss_mb": max((s["hwm"] for s in samples), default=0)}

    def judge_resources(self):
        found = self.resources()
        if not found["steady_by_cycle"]:
            return
        by_cycle = found["steady_by_cycle"]
        first = by_cycle[0]
        self.verdict(FD_GROWTH, not found["grew"]["fds"] and all(
            c["median_fds"] <= first["median_fds"] + FD_SLACK for c in by_cycle), found)
        self.verdict(MEMORY, not found["grew"]["rss"]
                     and found["peak_rss_mb"] <= self.args.max_rss_mb
                     and all(c["peak_rss_mb"] <= 1.5 * first["peak_rss_mb"] + 256
                             for c in by_cycle), found)

    def summary(self):
        ordered = sorted(self.latencies)
        report = {
            "soak": {name: getattr(self.args, name) for name in (
                "relay", "api", "cycles", "steady", "k", "offline_blocks", "seed", "max_rss_mb")},
            "elapsed_s": round(time.monotonic() - self.began, 1),
            "cycles": self.cycles, "failures": self.failures,
            "transactions": {
                **self.txs, "pending": len(self.pending), "last_error": self.last_tx_error,
                "forged_after_s": ordered and {
                    name: round(ordered[int(q * (len(ordered) - 1))], 1)
                    for name, q in (("p50", 0.5), ("p95", 0.95), ("max", 1))}},
            "comparisons": {**self.comparisons, "epochs": sorted(self.epochs),
                            "equal_values_in_another_encoding": dict(self.encodings)},
            "resources": self.resources(),
        }
        if self.observers:
            report["chain"] = {
                "epoch": self.last_epoch,
                "blocks": len(self.observers["reference"].snapshot()),
                "rollbacks": {name: {"count": len(self.observers[name].rollbacks),
                                     "deepest": max(self.observers[name].rollbacks, default=0)}
                              for name in ("relay", "reader")}}
        if self.follower:
            report["slow_follower"] = {"headers": self.follower.headers,
                                       "rollbacks": len(self.follower.rollbacks),
                                       "session_errors": len(self.follower.failures)}
        if self.api:
            report["api"] = self.api.report()
        return report

    def execute(self):
        self.make_genesis()
        marrow = self.args.relay == "marrow"
        if marrow:
            self.prepare_marrow()
        self.plan()
        if marrow:
            self.write_manifest()
            checked = self.check_config()
            self.verdict(CONFIG, checked["pass"], checked)
        self.verdicts[COMPLETE] = False
        # In the private network only: small send buffers, so that the slow reader holds the
        # relay's writes.
        Path("/proc/sys/net/ipv4/tcp_wmem").write_text("4096 16384 65536")
        self.nodes["relay"].start()  # first: the others find it at their first attempt
        self.listening("relay", cluster.RELAY_PORT)
        for name, node in self.nodes.items():
            if name != "relay":
                node.start()
        self.observe()
        threading.Thread(target=self.sample, daemon=True).start()
        try:
            self.start_up()
            self.prepare_load()
            self.follower = SlowFollower(self.args.magic)
            self.follower.start()
            if self.api:
                self.api.start()
            for number in range(1, self.args.cycles + 1):
                self.cycle(number)
            self.finish()
            self.verdicts[COMPLETE] = True
        except Stalled as error:
            cluster.log(f"stalled: {error}")
        except cluster.NodeExit as error:
            if error.name != "relay":
                raise
            self.verdict(UP, False, {"exit": str(error), **self.diagnose()})
        finally:
            self.judge_resources()
            self.save()
        self.verdicts.setdefault(UP, True)
        if self.nodes["relay"].process.poll() is None:
            self.graceful_stop(signal.SIGINT)
        self.close()
        report = self.summary()
        if marrow and self.verdicts[COMPLETE]:
            report["marrow_replay"] = replayed = self.replay()
            self.verdict(REPLAY, replayed["pass"], replayed)
        report.update(self.extra)  # served() notes a failed fetch
        return report, dict(self.verdicts)

    def close(self):
        self.stopped.set()
        if self.follower:
            self.follower.drain.set()
            self.follower.stop()
        super().close()

    def keep(self, target, report):
        super().keep(target, report)
        (target / "samples.json").write_text(json.dumps(self.samples) + "\n")


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--relay", choices=("marrow", "stock"), default="marrow")
    parser.add_argument("--marrow", type=Path, help="marrow binary or release prefix")
    parser.add_argument("--api", action="store_true",
                        help="also serve and check Ogmios and Blockfrost (--relay marrow)")
    parser.add_argument("--cycles", type=int, default=2)
    parser.add_argument("--steady", type=float, default=60,
                        help="seconds of load per cycle (at least 40)")
    parser.add_argument("--k", type=int, default=5, help="security parameter")
    parser.add_argument("--offline-blocks", type=int,
                        help="length of each outage (default 4 k, at least 2 k + 1)")
    parser.add_argument("--max-rss-mb", type=int, default=2048)
    parser.add_argument("--seed", type=int, default=1,
                        help="kill times and amounts (keys and chain are new in each run)")
    parser.add_argument("--keep", type=Path, help="copy configurations, genesis, manifest, "
                        "logs, samples and reports to DIR (never keys)")
    args = parser.parse_args(argv)
    if args.relay == "marrow" and not args.marrow:
        parser.error("--relay marrow needs --marrow")
    if args.api and args.relay != "marrow":
        parser.error("--api needs --relay marrow")
    args.offline_blocks = args.offline_blocks or 4 * args.k
    if args.cycles < 1 or args.steady < 40 or args.offline_blocks < 2 * args.k + 1:
        parser.error("needs --cycles >= 1, --steady >= 40 and --offline-blocks >= 2 k + 1")
    # What cluster.py reads. Its outage plan lets the producers peer directly, so the chain
    # goes on while the relay is down.
    vars(args).update(producers=2, scenario="outage", seconds=0, tx=False, f=F, magic=MAGIC,
                      conway_epoch=CONWAY_EPOCH, delay=DELAY, epoch=round(10 * args.k / F))
    return args


def main(argv):
    args = parse_args(argv)
    if cluster.MOUNT_MARK in os.environ:
        cluster.Cluster = Soak  # cluster.inside sets the namespaces up, runs it and reports
        return cluster.inside(args, Path(os.environ.pop(cluster.MOUNT_MARK)))
    cluster.pinned_inputs()  # fetches the inputs once, while there is still a network
    mount = tempfile.mkdtemp(prefix="marrow-soak.")
    try:
        if subprocess.run([*cluster.UNSHARE, "true"]).returncode:
            cluster.log("cannot make private user, network, mount and pid namespaces")
            return 125
        return subprocess.run([*cluster.UNSHARE, sys.executable, os.path.abspath(__file__), *argv],
                              env={**os.environ, cluster.MOUNT_MARK: mount}).returncode
    finally:
        os.rmdir(mount)


if __name__ == "__main__":
    for signum in cluster.SIGNALS:
        signal.signal(signum, cluster.interrupt)
    try:
        sys.exit(main(sys.argv[1:]))
    except cluster.Stop as stop:
        sys.exit(128 + stop.signum)
