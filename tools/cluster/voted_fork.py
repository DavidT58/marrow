#!/usr/bin/env python3
"""A hard fork that the genesis delegates vote for, Babbage to Conway, on a private chain of the
pinned stock 10.5.3 release.

    voted_fork.py [--marrow PREFIX] [--vote early|late] [--rollback] [--k K] [--epoch SLOTS]
                  [--no-restart] [--keep DIR]

The reference announces a voted hard fork only once k blocks of the voting epoch stand at or after
the point of no return, the first slot of the next epoch less 2 ceil(3k/f). This lab makes such a
vote with the stock CLI and compares the nodes at every block of the chain.

1. Vote. Two stock producers and stock nodes that record their chains start in Babbage at protocol
version 8. The configuration forces no Conway: the protocol version alone starts it. All genesis
keys propose protocol 9 (`compatible babbage governance action create-protocol-parameters-update`),
their delegates witness it (`transaction signed-transaction`), and the CLI submits it to both
producers. --vote early: in epoch 0 before its point of no return, so Conway starts at epoch 1.
--vote late: after it, for epoch 1: the blocks of epoch 0 past its point of no return must not
count, and Conway starts at epoch 2. --rollback: at the point of no return the producers lose
each other. The shorter branch, of 2 to k-2 blocks, stops; the longer one goes on alone. The
producers stop once the chain is in Conway.

2. Replay. A stock reference, a stock control and, with --marrow, Marrow start from empty
databases. Each follows only the recording nodes, over its own links, which let one header through
at a time. With --rollback the nodes follow the shorter branch first, then switch to the longer
one, so the blocks past the point of no return that they counted must be forgotten. At every step
each node must hold the same tip and give the same bytes for the block number, the current era, the
era history, the epoch, the protocol parameters, the proposed updates and the governance state.
Unless --no-restart, the control and Marrow restart on their databases twice (after the second
block past the point of no return, or after the switch; and after the (k+1)th) and must answer the
same again.

Checks: the vote is in the block that it was meant for; the chain turns into Conway at the voted
epoch; the reference shows Conway first at the k-th block past the point of no return (the lab's
own expectation, which the reference decides); the control (stock against stock) and Marrow answer
as the reference at every step and after each restart.

The network is private as that of cluster.py: loopback only, keys on a tmpfs.

stdout: one JSON report. Exit status: 0 all checks pass, 1 a check fails, 125 the harness fails.
"""

import argparse
import json
import math
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from fractions import Fraction
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / part) for part in ("cluster", "reference", "state")]

import cluster  # noqa: E402  nodes, configurations and manifests of a private network
import n2c  # noqa: E402  tools/state/n2c.py
import peers  # noqa: E402  chain observer and links that hold headers back
import utxo  # noqa: E402

SOURCE_PORT, CONTROL_PORT = 3030, 3040
CUT_PORT = 4200  # the link of producer n to the other one, with --rollback: CUT_PORT + n
LINKS = 4100  # the gated link of the n-th node of the replay to its j-th source: LINKS + 10n + j
TARGET = "relay"  # Marrow's node: cluster's manifest and check-config read the files of "relay"
PORTS = {"reference": cluster.REFERENCE_PORT, "control": CONTROL_PORT, TARGET: cluster.RELAY_PORT}
LABELS = {TARGET: "marrow"}
NTC_VERSION = 19  # the last node-to-client version that asks for the proposed updates
BABBAGE_BLOCK, CONWAY_BLOCK = 6, 7  # the era tags of blocks on the wire
CONWAY = n2c.ERAS.index("Conway")  # the hard fork combinator's era index
ERA_QUERIES = {"epoch": [1], "protocol parameters": [3], "proposed updates": [4],
               "governance state": [24]}
FEE = 500_000
CONWAY_TAIL = 10  # slots of Conway that the recorded chain holds, at least

IN_TIME = "the vote is in a block before the point of no return of epoch 0"
LATE = "the vote is in a block of epoch 0 past its point of no return"
TURNS = "the stock chain turns from Babbage into Conway at the voted epoch"
KTH = ("the reference shows Conway first at the k-th block past the point of no return and keeps "
       "it")


def history_text(raw):
    """The eras of an interpreter answer from Babbage on, as "Name first..end" in epochs; the
    eras before it are empty at epoch 0."""
    return ", ".join(f"{n2c.ERAS[index]} {start[2]}..{'' if end is None else end[2]}"
                     for index, (start, end, _params) in enumerate(n2c.decode(raw))
                     if index >= n2c.ERAS.index("Babbage"))


def summary(answers):
    if answers is None:
        return "no answer at this block"
    parameters = n2c.decode(answers["protocol parameters"])[0]
    # Parameter 12 starts the protocol version: one pair, or two fields.
    version = parameters[12] if isinstance(parameters[12], list) else parameters[12:14]
    return (f"{n2c.ERAS[n2c.decode(answers['current era'])]} epoch "
            f"{n2c.decode(answers['epoch'])[0]} protocol {version[0]}.{version[1]}; history "
            f"{history_text(answers['era history'])}")


def visible(answers):
    """Whether the era history of `answers` holds Conway."""
    return answers is not None and len(n2c.decode(answers["era history"])) > CONWAY


class VotedFork(cluster.Cluster):
    def __init__(self, *args):
        super().__init__(*args)
        self.window = math.ceil(Fraction(3 * self.args.k) / Fraction(str(self.args.f)))
        self.fork_slot = (self.args.vote_epoch + 1) * self.args.epoch
        self.cutoff = self.fork_slot - 2 * self.window
        self.names = ["reference", "control", *([TARGET] if self.args.marrow else [])]
        self.ways, self.allowed = {}, []  # per node, its links; per source, the headers let through
        self.cut_links, self.parked = [], {}
        self.stuck, self.evidence = {}, {}

    def hard_forks(self):
        # No Test*HardForkAtEpoch for Conway: only the voted protocol version starts it.
        return {era: 0 for era in cluster.ERAS[:-1]}

    def make_genesis(self):
        super().make_genesis()
        path = self.genesis["shelley"][0]
        genesis = json.loads(path.read_bytes())
        genesis["protocolParams"]["protocolVersion"] = {"major": 8, "minor": 0}
        genesis["updateQuorum"] = len(genesis["genDelegs"])  # every genesis delegate votes
        path.write_text(json.dumps(genesis))
        self.genesis["shelley"] = (path, self.cli("hash", "genesis-file", "--genesis", path).strip())
        self.evidence["genesis"] = {"genesis_keys": len(genesis["genDelegs"]),
                                    "update_quorum": genesis["updateQuorum"]}

    def counts(self, block):
        """Whether `block` is past the point of no return of the voting epoch."""
        return self.cutoff <= block["slot"] < self.fork_slot

    def past(self, chain):
        return sum(map(self.counts, chain))

    # Phase 1: the chain with the vote.

    def record(self, name, roots):
        """A stock node on the port of its number that follows `roots`, and an observer of
        its chain."""
        port = SOURCE_PORT + int(name.removeprefix("source") or 0)
        self.stock_node(name, port, roots)
        self.nodes[name].start()
        observer = self.observers[name] = peers.Observer(name, str(self.socket(name)),
                                                         self.args.magic)
        observer.start()
        return port, observer

    def forge(self):
        """The recorded chain and, with --rollback, the branch that lost: (chain, branch,
        ports of the recording nodes)."""
        ports = {name: cluster.RELAY_PORT + i for i, name in enumerate(self.producers, 1)}
        for i, name in enumerate(self.producers, 1):
            keys = self.run / f"testnet/pools-keys/pool{i}"
            if self.args.rollback:
                self.cut_links.append(peers.Link(CUT_PORT + i, ports[self.producers[2 - i]],
                                                 self.args.delay))
                roots = [CUT_PORT + i]
            else:
                roots = [p for n, p in ports.items() if n != name]
            self.stock_node(name, ports[name], roots,
                            ["--shelley-kes-key", keys / "kes.skey",
                             "--shelley-vrf-key", keys / "vrf.skey",
                             "--shelley-operational-certificate", keys / "opcert.cert"])
            self.nodes[name].start()
        recorders = ([self.record(f"source{i}", [ports[name]])
                      for i, name in enumerate(self.producers, 1)] if self.args.rollback
                     else [self.record("source", list(ports.values()))])
        record = recorders[0][1]

        def tip_slot():
            chain = record.snapshot()
            return chain[-1]["slot"] if chain else -1

        # A node opens its sockets at the system start. The vote for epoch 1 is valid only
        # after the point of no return of epoch 0, which the mempool reads at the tip.
        first_cutoff = self.args.epoch - 2 * self.window
        late = self.args.vote_epoch == 1
        start_at = first_cutoff if late else 0
        if not self.wait(lambda: tip_slot() >= start_at, self.start + start_at + 40 - time.time()):
            raise cluster.Failure("the producers did not make a chain in time")
        txid = self.vote(next(iter(self.observers)))

        def included():
            return next((b for b in record.snapshot() if txid in b["txs"]), None)
        if not (block := self.wait(included, 60)):
            raise cluster.Failure("no block holds the vote")
        self.evidence["vote"] = {"target_epoch": self.args.vote_epoch, "tx": txid,
                                 "included": {"slot": block["slot"], "block": block["block"]},
                                 "cutoff_slot": self.cutoff, "fork_slot": self.fork_slot}
        if late:
            verdict, good = LATE, first_cutoff <= block["slot"] < self.args.epoch
        else:
            verdict, good = IN_TIME, block["slot"] < first_cutoff
        self.verdicts[verdict] = good
        if not good:
            raise cluster.Failure(f"the vote entered the block at slot {block['slot']}, not where "
                                  "the case needs it")
        loser = None
        if self.args.rollback:
            winner, loser = self.partition(recorders)
            recorders = [winner, loser]
            record = winner[1]

        def in_conway():
            chain = record.snapshot()
            return (chain and chain[-1]["slot"] >= self.fork_slot + CONWAY_TAIL
                    and sum(b["era"] == CONWAY_BLOCK for b in chain) >= 3)
        if not self.wait(in_conway, self.start + self.fork_slot + 60 - time.time()):
            raise cluster.Failure("the stock chain did not reach Conway with this vote")
        for name in self.producers:
            if name in self.nodes:
                self.nodes.pop(name).stop()
        time.sleep(2)  # their last blocks reach the recording nodes
        chain = record.snapshot()
        branch = loser[1].snapshot() if loser else None
        for _, observer in recorders:
            observer.stop()
            observer.join(5)
        return chain, branch, [port for port, _ in recorders]

    def partition(self, recorders):
        """Cut the producers off each other near the point of no return and stop the producer of
        the shorter branch once it has 2 to k-2 blocks and the other more, so that the switch
        to the longer branch drops counted blocks. Returns (winner, loser) of `recorders`."""
        observers = [observer for _, observer in recorders]
        if not self.wait(lambda: (c := observers[0].snapshot()) and c[-1]["slot"] >= self.cutoff - 2,
                         self.start + self.cutoff + 30 - time.time()):
            raise cluster.Failure("the chain did not reach the point of no return in time")
        for link in self.cut_links:
            link.down()

        def shorter():
            chains = [observer.snapshot() for observer in observers]
            common = cluster.common_prefix(*chains)
            i = int(len(chains[1]) < len(chains[0]))
            depth = len(chains[i]) - common
            switched = chains[1 - i][:common + depth + 1]
            if (2 <= depth <= self.args.k - 2 and len(switched) == common + depth + 1
                    and self.past(switched) < self.args.k
                    <= self.past(switched) + self.past(chains[i][common:])):
                return (i,)
            return None
        if not (found := self.wait(shorter, self.start + self.fork_slot - 20 - time.time())):
            raise cluster.Failure("the partition did not make branches that fit the case")
        i = found[0]
        self.nodes.pop(self.producers[i]).stop()
        time.sleep(1)  # its last block reaches its recording node
        name = f"source{i + 1}"  # it keeps the shorter branch for the replay
        node = self.parked[name] = self.nodes.pop(name)
        node.stop()
        return recorders[1 - i], recorders[i]

    def vote(self, source):
        """All genesis keys propose protocol 9 for epoch `vote_epoch`. Their delegates and the
        funds key sign one transaction, which goes to both producers."""
        testnet, out = self.run / "testnet", self.run / "vote"
        out.mkdir()
        net = ["--testnet-magic", self.args.magic]
        genesis_keys = sorted(testnet.glob("genesis-keys/genesis*/key.vkey"))
        delegate_keys = sorted(testnet.glob("delegate-keys/delegate*/key.skey"))
        self.cli("compatible", "babbage", "governance", "action",
                 "create-protocol-parameters-update", "--epoch", self.args.vote_epoch,
                 *(word for key in genesis_keys
                   for word in ("--genesis-verification-key-file", key)),
                 "--protocol-major-version", 9, "--protocol-minor-version", 0,
                 "--out-file", out / "proposal")
        funds_key = testnet / "utxo-keys/utxo1"
        address = self.cli("conway", "address", "build", "--payment-verification-key-file",
                           funds_key / "utxo.vkey", *net).strip()
        funds = json.loads(self.cli("query", "utxo", "--address", address, "--output-json",
                                    "--socket-path", self.socket(source), *net))
        spent = max(funds, key=lambda point: funds[point]["value"]["lovelace"])
        self.cli("compatible", "babbage", "transaction", "signed-transaction", "--tx-in", spent,
                 "--tx-out", f"{address}+{funds[spent]['value']['lovelace'] - FEE}",
                 "--update-proposal-file", out / "proposal",
                 *(word for key in (funds_key / "utxo.skey", *delegate_keys)
                   for word in ("--signing-key-file", key)),
                 *net, "--fee", FEE, "--out-file", out / "tx.signed")
        txid = self.cli("conway", "transaction", "txid", "--output-text", "--tx-file",
                        out / "tx.signed").strip()
        if txid.startswith("{"):
            txid = json.loads(txid)["txhash"]
        refused = []
        for name in self.producers:
            try:
                self.cli("conway", "transaction", "submit", "--tx-file", out / "tx.signed",
                         "--socket-path", self.socket(name), *net)
            except cluster.Failure as error:  # the other producer may already have sent it
                refused.append(error)
        if len(refused) == len(self.producers):
            raise refused[0]
        cluster.log(f"submitted the vote {txid} for epoch {self.args.vote_epoch}")
        return txid

    # Phase 2: the replay.

    def steps(self, chain, branch):
        """The steps of the replay: the tip that every node must reach, the headers that each
        source lets through for it (by the number of the source), and the counted blocks of
        the tip's own chain."""
        common = cluster.common_prefix(chain, branch) if branch else 0
        steps = []

        def step(path, release, **facts):
            steps.append({"block": path[-1], "past": self.past(path), "release": release, **facts})
        for i in range(common):
            step(chain[:i + 1], {0: [chain[i]], 1: [chain[i]]})
        if not branch:
            for i in range(len(chain)):
                step(chain[:i + 1], {0: [chain[i]]})
            return steps
        depth = len(branch) - common
        for i in range(common, len(branch)):
            step(branch[:i + 1], {1: [branch[i]]}, on="shorter branch")
        step(chain[:common + depth + 1], {0: chain[common:common + depth + 1]}, on="switch",
             dropped=depth, dropped_past_no_return=self.past(branch[common:]))
        for i in range(common + depth + 1, len(chain)):
            step(chain[:i + 1], {0: [chain[i]]})
        return steps

    def add_followers(self, sources, first):
        """A node for each name of the replay, with one gated link to each source port of
        `sources`; `first` is the hash that all may hear of at the start."""
        self.allowed = [{first} for _ in sources]
        for n, name in enumerate(self.names, 1):
            self.ways[name] = []
            for j, (port, allowed) in enumerate(zip(sources, self.allowed)):
                gate = peers.Gate()
                gate.headers = allowed
                self.ways[name].append(peers.MessageLink(LINKS + 10 * n + j, port,
                                                         self.args.delay, gate, True))
            roots = [LINKS + 10 * n + j for j in range(len(sources))]
            if name == TARGET:
                config, topology = self.write_node(name, roots)
                argv = self.run_argv(self.marrow_bin, name, PORTS[name], config, topology)
                self.nodes[name] = cluster.Node(name, self.run / name, argv, self.marrow_env)
            else:
                self.stock_node(name, PORTS[name], roots, initiator_only=True)

    def serve_alone(self, name):
        """Start the recording node `name` again, on its database and with no peer of its own."""
        topology = self.config / f"{name}-topology.json"
        document = json.loads(topology.read_bytes())
        document["localRoots"] = []
        topology.write_text(json.dumps(document, indent=1) + "\n")
        node = self.nodes[name] = self.parked.pop(name)
        node.start()
        self.listening(name, int(node.argv[node.argv.index("--port") + 1]))

    def answers(self, client):
        era = client.query([0, [2, [1]]])
        found = {"block number": client.query([2]), "current era": era,
                 "era history": client.query([0, [2, [0]]])}
        for label, query in ERA_QUERIES.items():
            found[label] = client.query([0, [0, [n2c.decode(era), query]]])
        return found

    def at(self, name, block, limit=60):
        """The answers of `name` from one acquired state whose tip is `block`, or None."""
        wanted = [block["slot"], bytes.fromhex(block["hash"])]
        deadline = time.monotonic() + limit
        while True:
            self.check_alive()
            try:
                with n2c.Client(self.socket(name), self.args.magic, 30, NTC_VERSION) as client:
                    seen = n2c.decode(client.query([3]))  # GetChainPoint
                    if seen == wanted:
                        return self.answers(client)
            except (OSError, utxo.Bad) as error:
                seen = error
            if time.monotonic() >= deadline:
                last = f"slot {seen[0]}" if isinstance(seen, list) and seen else str(seen)
                self.stuck[name] = {"wanted_slot": block["slot"], "last": last[-300:]}
                return None
            time.sleep(0.02)

    def restart(self, name, count):
        node = self.nodes[name]
        node.stop()
        node.log.rename(node.folder / f"node.{count}.log")
        node.start()

    def replay(self, steps):
        """Every node's answers at every step, and those of the nodes under test again after
        their restarts: ([answers by step], [(step, answers by node)])."""
        points = []
        if self.args.restart:
            after_switch = next((i for i, s in enumerate(steps) if s.get("on") == "switch"), None)
            second = next(i for i, s in enumerate(steps) if s["past"] == 2)
            later = next(i for i, s in enumerate(steps) if s["past"] == self.args.k + 1
                         and s.get("on") != "shorter branch")
            points = [second if after_switch is None else after_switch, later]
        following, seen, again = list(self.names), [], []
        for index, step in enumerate(steps):
            for j, blocks in step["release"].items():
                self.allowed[j].update(b["hash"] for b in blocks)
            for name in following:
                for j in step["release"]:
                    self.ways[name][j].release()
            block = step["block"]
            answers = {name: self.at(name, block) for name in following}
            if answers["reference"] is None:
                raise cluster.Failure(f"the reference did not take the block at slot "
                                      f"{block['slot']}: {self.stuck['reference']}")
            seen.append(answers)
            following = [name for name in following if answers[name] is not None]
            if index in points:
                for name in following[1:]:
                    self.restart(name, points.index(index) + 1)
                again.append((index, {name: self.at(name, block) for name in following[1:]}))
                cluster.log(f"restarted {', '.join(following[1:])} at slot {block['slot']}")
                following = [following[0],
                             *(n for n in following[1:] if again[-1][1][n] is not None)]
        return seen, again

    def execute(self):
        self.make_genesis()
        if self.args.marrow:
            self.prepare_marrow()
        chain, branch, sources = self.forge()
        conway = next((i for i, b in enumerate(chain) if b["era"] == CONWAY_BLOCK), None)
        self.verdicts[TURNS] = conway is not None and all(
            (b["era"] == CONWAY_BLOCK) == (b["slot"] >= self.fork_slot)
            and b["era"] in (BABBAGE_BLOCK, CONWAY_BLOCK) for b in chain)
        if not self.verdicts[TURNS] or self.past(chain) <= self.args.k:
            raise cluster.Failure(f"the recorded chain does not fit the case: {self.past(chain)} "
                                  "blocks past the point of no return, or no clean turn into "
                                  "Conway")
        steps = self.steps(chain, branch)
        if branch:
            switch = next(s for s in steps if s.get("on") == "switch")
            # A count that the rollback does not restore would show Conway too early.
            if not (switch["past"] < self.args.k
                    <= switch["past"] + switch["dropped_past_no_return"]):
                raise cluster.Failure("the branches do not fit the case: the switch does not drop "
                                      "counted blocks")
            for name in list(self.parked):
                self.serve_alone(name)
        self.add_followers(sources, chain[0]["hash"])
        if self.args.marrow:
            self.write_manifest()
            self.evidence["check_config"] = self.check_config()
        for name in self.names:
            self.nodes[name].start()
        seen, again = self.replay(steps)
        return self.judge(chain, conway, steps, seen, again)

    def judge(self, chain, conway, steps, seen, again):
        k = self.args.k

        def place(index):
            step = steps[index]
            return {"slot": step["block"]["slot"], "block": step["block"]["block"],
                    "past_no_return": step["past"],
                    **{key: step[key] for key in ("on", "dropped", "dropped_past_no_return")
                       if key in step}}

        def first_shown(name):
            return next((i for i, answers in enumerate(seen) if visible(answers.get(name))), None)

        self.verdicts[KTH] = all(
            visible(answers["reference"]) == (step["past"] >= k)
            for step, answers in zip(steps, seen))
        differences = {}
        for name in self.names[1:]:
            label = LABELS.get(name, name)
            off = [i for i, answers in enumerate(seen)
                   if answers.get(name) != answers["reference"]]
            off_after = [i for i, answers in again if answers.get(name) != seen[i]["reference"]]
            self.verdicts[f"{label} answers as the reference at every step"] = not off
            if self.args.restart:
                self.verdicts[f"{label} answers as the reference after each restart"] = (
                    len(again) == 2 and all(name in answers for _, answers in again)
                    and not off_after)
            if off:
                first = []
                for i in off[:3]:
                    reference, target = seen[i]["reference"], seen[i].get(name)
                    first.append({**place(i), "queries": [q for q in reference
                                                           if not target or target[q] != reference[q]],
                                  "reference": summary(reference), label: summary(target)})
                differences[label] = {"steps": len(off), "of": len(steps), "first": first}
        near = [i for i, s in enumerate(steps) if 1 <= s["past"] <= k + 1 or s.get("on") == "switch"]
        first_conway = next(i for i, s in enumerate(steps) if s["block"]["era"] == CONWAY_BLOCK)
        rows = []
        for i in sorted({max(0, near[0] - 1), *near, first_conway - 1, first_conway}):
            reference = seen[i]["reference"]
            row = {**place(i), "reference": summary(reference)}
            for name in self.names[1:]:
                if name in seen[i] and seen[i][name] != reference:
                    row[LABELS.get(name, name)] = summary(seen[i][name])
            rows.append(row)

        def after_restart(name, i, answers):
            state = "same" if answers == seen[i]["reference"] else summary(answers)
            return state if answers == seen[i][name] else f"{state}; changed by the restart"
        report = {
            **self.evidence,
            "chain": {"blocks": len(chain), "counted_slots": [b["slot"] for b in chain
                                                             if self.counts(b)],
                      "first_conway_block": {"slot": chain[conway]["slot"],
                                             "block": chain[conway]["block"]}},
            "conway_shown_from": {LABELS.get(name, name): None if (i := first_shown(name)) is None
                                  else place(i) for name in self.names},
            "restarts": [{**place(i), **{LABELS.get(n, n): after_restart(n, i, a)
                                         for n, a in answers.items()}} for i, answers in again],
            "window": rows,
        }
        if differences:
            report["differences"] = differences
        if self.stuck:
            report["stuck"] = {LABELS.get(n, n): v for n, v in self.stuck.items()}
        checks = dict(self.verdicts)
        if self.args.marrow:
            checks["marrow check-config"] = self.evidence["check_config"]["pass"]
        return report, checks

    def keep(self, target, report):
        super().keep(target, report)
        for path in self.run.glob("*/node.[0-9].log"):  # the logs before each restart
            shutil.copyfile(path, target / f"{path.parent.name}.{path.name}")


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--marrow", type=Path, help="marrow binary or release prefix")
    parser.add_argument("--vote", choices=("early", "late"), default="early",
                        help="before or after the point of no return of epoch 0 (default early)")
    parser.add_argument("--rollback", action="store_true",
                        help="switch every node from a branch past the point of no return")
    parser.add_argument("--k", type=int, default=5, help="security parameter (default 5)")
    parser.add_argument("--epoch", type=int,
                        help="epoch length in slots (default 4 ceil(3k/f) = 24 k)")
    parser.add_argument("--magic", type=int, default=4242)
    parser.add_argument("--no-restart", dest="restart", action="store_false")
    parser.add_argument("--keep", type=Path, help="copy configurations, genesis, manifest, logs "
                        "and the report to DIR (never keys)")
    args = parser.parse_args(argv)
    if args.k < (4 if args.rollback else 3):
        parser.error("--k is too small to tell the k-th block from the first")
    window = 6 * args.k  # ceil(3k/f) with f = 0.5
    args.epoch = args.epoch or 4 * window
    if args.epoch < 2 * window + 30:
        parser.error(f"--epoch below {2 * window + 30} leaves no time to vote before the point of "
                     "no return")
    options = ["--relay", "marrow" if args.marrow else "stock", "--producers", "2", "--no-tx",
               "--k", str(args.k), "--f", "0.5", "--epoch", str(args.epoch),
               "--magic", str(args.magic)]
    if args.marrow:
        options += ["--marrow", str(args.marrow)]
    if args.keep:
        options += ["--keep", str(args.keep)]
    settings = cluster.parse_args(options)
    settings.conway_epoch, settings.seconds = None, 0  # no forced Conway, run step by step
    settings.scenario = f"voted fork, {args.vote} vote{', rollback' if args.rollback else ''}"
    settings.vote_epoch, settings.restart = int(args.vote == "late"), args.restart
    settings.rollback = args.rollback
    return settings


def main(argv):
    settings = parse_args(argv)
    cluster.Cluster = VotedFork  # inside() keeps the namespaces, the tmpfs and the cleanup
    if cluster.MOUNT_MARK in os.environ:
        return cluster.inside(settings, Path(os.environ.pop(cluster.MOUNT_MARK)))
    cluster.pinned_inputs()  # fetches the inputs once, while there is still a network
    mount = tempfile.mkdtemp(prefix="marrow-voted-fork.")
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
