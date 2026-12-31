#!/usr/bin/env python3
"""A forced branch switch under Marrow's own APIs, and a rebuild of its Blockfrost index.

    api_switch.py --marrow PATH [--mode run|serve] [--load [RATE]] [--keep DIR]
    api_switch.py --relay stock|dingo [--load [RATE]] [--keep DIR]

The private network of tools/forkproof: loopback only, disposable keys on a tmpfs, the pinned
cardano-node 10.5.3, Conway from genesis and three stock block producers. Marrow serves
Ogmios and Blockfrost. An unmodified stock node follows the same producers over links of its
own. Compare the answers with its recorded chain, CLI and node socket. Only the stock CLI
makes transactions, and it submits them to stock nodes only.

1. From epoch 1 on, a stake registration goes into a common block. Then producers 2 and 3 are
   cut off from Marrow and the control, and each side gets a transaction that spends the same
   output. Producer 1 stops forging once its branch holds its transaction under two blocks or
   more, producers 2 and 3 once theirs is two blocks longer: the network rests at two tips.
2. Blockfrost answers as the first branch. One Ogmios client follows it from the common tip and
   waits for the next block; another one holds an acquired ledger state at its tip.
3. The heal. The waiting request is answered with a roll back to the fork point, then the
   client gets exactly the blocks of the control's replacement chain. The held state answers as
   before until it is released, then as the control. While Marrow switches, every Blockfrost
   answer is 503, the first branch's or that of a prefix of the replacement at least as long,
   and none is of an earlier chain than an answer before it.
4. Marrow restarts, then restarts without its Blockfrost index, <database>/blockfrost. Both
   times every answer is a refused connection, 503 or exactly the replacement's, and then
   every answer of Blockfrost and of Ogmios is as before.

The blocks after the fork point, /blocks/{hash}/next?count=100, are compared row by row: hash,
height, slot, transaction count, parent, successor and confirmations, all of one chain at one
tip.

--load [RATE] also reads both APIs with fixed-rate clients (switch_readers.py, RATE requests a
second each, default 10) from before each transition until after it: the heal, the restart and
the rebuild. Ogmios: two WebSocket clients and one HTTP; Blockfrost: two persistent clients
and one that reconnects. At the heal one more client reads the state that it acquired at the
first tip. Each surface's reads are counted per transition under "readers".

With --relay stock a stock node with the external Ogmios 6.8.0 takes Marrow's place, without
Blockfrost: the control run of this harness.

With --relay dingo the pinned Dingo 0.103.3 takes Marrow's place, as api_load.py runs it:
`dingo serve` in storage mode api with strict validation and its own Ogmios and Blockfrost. It
is judged like Marrow, without the rebuild: only Marrow keeps its index apart from its ledger,
and Dingo's ledger is never deleted. A difference of its Blockfrost answers fails the check and
the run goes on, so that the report names every differing route. Dingo refuses an epoch that
does not exceed 4k/f slots, so its default epoch is longer.

stdout: one JSON report. Exit status: 0 all checks pass, 1 a check fails, 2 inconclusive (the
stock nodes did not take the shape of the fork: run again), 125 the harness fails.
"""

import argparse
import collections
import ctypes
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from typing import Callable, NamedTuple

import clients_flow  # first: it puts forkproof, cluster and the tools they use on the path
import api_load  # puts tools/apilab on the path
import cluster
import forkproof
import gov_compare
import n2c
import ogmios
import paired  # how the API lab configures Dingo
import peers
import probes
import reference
import switch_readers

from clients_flow import point

OGMIOS_VERSION = "6.8.0"  # of the stock control run
OGMIOS_PORT, BLOCKFROST_PORT = 1337, 3040  # the control node listens on 3030
AMOUNT = 10**11  # what each side's transaction pays to that side's wallet
ABSENT = "404"  # what a chain answers to a route that Blockfrost answers with 404
SUSTAIN = 3  # seconds that the --load readers read before and after a transition
NOT_COVERED = ["submitting a transaction through either API",
               "a switch deeper than k, or one forced across an epoch boundary",
               "SIGKILL of the node under test"]


class Question(NamedTuple):
    """A read of a built-in API, a Blockfrost GET or an Ogmios (method, params), and what a
    chain, the observer's block facts from origin, answers."""

    path: str | tuple
    truth: Callable  # chain: what `read` gives of the right body, or ABSENT
    read: Callable  # the body of a 200 answer: what is compared


def get(path):
    """(status, JSON body) of GET /api/v0`path`; status None: no answer."""
    connection = http.client.HTTPConnection("127.0.0.1", BLOCKFROST_PORT, timeout=10)
    try:
        connection.request("GET", "/api/v0" + path)
        response = connection.getresponse()
        data = response.read()
    except (OSError, http.client.HTTPException) as error:
        return None, type(error).__name__
    finally:
        connection.close()
    try:
        return response.status, json.loads(data)
    except ValueError:
        return response.status, data[:200].decode(errors="replace")


def seen(question, status, body):
    """What an answer says, to compare with question.truth(chain)."""
    if status == 404:
        return ABSENT
    if status != 200:
        return ("status", status, body)
    try:
        return question.read(body)
    except (KeyError, TypeError, ValueError, StopIteration) as error:
        return ("unreadable", repr(error), body)


def lovelace(amounts):
    return int(next(a["quantity"] for a in amounts if a["unit"] == "lovelace"))


def holder(chain, txid):
    """The block of `chain` that holds the transaction, or None."""
    return next((b for b in chain if txid in b["txs"]), None)


def ada_outputs(rows):
    """{"txid#index": (address, lovelace)} of an Ogmios UTxO answer."""
    return {ref: (address, value["ada"]["lovelace"])
            for ref, (address, value) in clients_flow.outputs(rows).items()}


def delegate(rewards, key):
    """The pool that rewardAccountSummaries gives the stake key `key`, or None."""
    entry = clients_flow.summary(rewards, key) or {}
    # Ogmios 7 names the pool "stakePool", 6.8.0 "delegate".
    return (entry.get("stakePool") or entry.get("delegate") or {}).get("id")


def ogmios_identity(block):
    issuer = peers.blake2b(bytes.fromhex(block["issuer"]["verificationKey"]), 28).hex()
    return (block["id"], block["slot"], block["height"], block["ancestor"],
            clients_flow.tx_ids(block), issuer)


def observed_identity(chain, i):
    """What ogmios_identity gives for the block chain[i], i > 0, of an observer."""
    b = chain[i]
    return (b["hash"], b["slot"], b["block"], chain[i - 1]["hash"], b["txs"], b["issuer"])


class BuiltIn:
    """Marrow's own Ogmios, as an endpoint of clients_flow's Follower and Held."""

    label = "relay"

    def session(self, timeout=60):
        return ogmios.Session(OGMIOS_PORT, timeout)

    def call(self, method, params=None):
        with self.session() as session:
            return session.call(method, params)


class Pending(threading.Thread):
    """A nextBlock whose answer is read whenever it comes."""

    def __init__(self, session):
        super().__init__(daemon=True)
        self.session, self.reply, self.at = session, None, None
        self.start()

    def run(self):
        try:
            self.reply = self.session.call("nextBlock")
        except (OSError, ValueError, ogmios.ClientError) as error:
            self.reply = {"error": f"{type(error).__name__}: {error}"}
        self.at = time.monotonic()


class Poller(threading.Thread):
    """Asks every question in turn, again and again, until stopped."""

    def __init__(self, questions):
        super().__init__(daemon=True)
        self.questions, self.samples, self.rounds = questions, [], 0
        self.stopping = threading.Event()
        self.start()

    def run(self):
        while not self.stopping.is_set():
            for name, question in self.questions.items():
                sent = time.monotonic()
                self.samples.append((name, sent, *get(question.path)))
            self.rounds += 1
            self.stopping.wait(0.01)

    def stop(self):
        self.stopping.set()
        self.join(60)


class Switch(clients_flow.Flow):
    """clients_flow's partitionable network, with the built-in APIs as the clients."""

    def __init__(self, args, run, stock, release, apex, executable):
        super().__init__(args, run, stock, release, apex, executable)
        self.builtin = args.relay != "stock"  # Marrow's or Dingo's own Ogmios and Blockfrost
        self.routes, self.txids, self.sessions, self.pollers = {}, {}, [], []
        self.answers_before, self.loads = {}, []

    def run_argv(self, binary, name, port, config, topology):
        if name == "relay" and self.args.relay == "dingo":
            return self.dingo_argv(config, topology)
        argv = super().run_argv(binary, name, port, config, topology)
        if name != "relay" or not self.builtin:
            return argv
        if self.args.mode == "serve":
            argv[argv.index("--storage-mode") + 1] = "api"
        return argv + ["--ogmios-port", str(OGMIOS_PORT), "--blockfrost-port",
                       str(BLOCKFROST_PORT)]

    def dingo_argv(self, config, topology):
        """`dingo serve` with its own Ogmios and Blockfrost, as api_load.py runs it."""
        folder = self.run / "relay"
        settings = folder / "dingo.yaml"
        settings.write_text(paired.DINGO_API % {
            "ogmios": OGMIOS_PORT, "blockfrost": BLOCKFROST_PORT, "metrics": 0})
        return [str(part) for part in (
            self.executable, "serve", "--config", settings, "--network", "", "--network-magic",
            self.args.magic, "--cardano-config", config, "--topology", topology, "--data-dir",
            folder / "db", "--socket-path", self.socket("relay"), "--bind-addr", "127.0.0.1",
            "--port", cluster.RELAY_PORT, "--peer-sharing=false", "--storage-mode", "api")]

    def plan(self):
        super().plan()
        if self.args.relay == "dingo":
            self.nodes["relay"].env = {"PATH": os.defpath, "HOME": str(self.run / "relay")}

    def check(self, name, ok, detail=None):
        """With Dingo, whose differences do not stop the run, a check stays failed once it
        failed, and the report says why."""
        if self.args.relay != "dingo":
            return super().check(name, ok, detail)
        passed = super().check(name, ok, detail)
        failures = self.results.setdefault("failures", {})
        if not passed:
            failures.setdefault(name, json.dumps(detail, default=str)[:4000])
        self.checks[name] = name not in failures
        return passed

    def expect(self, name, ok, detail=None):
        """require(), but a difference of Dingo's only fails the check: the run goes on, so that
        the report names every difference."""
        (self.check if self.args.relay == "dingo" else self.require)(name, ok, detail)

    def drive(self):
        self.prepare()
        self.warm_up()
        fork, near, far = self.take_fork()
        if self.builtin:
            self.first_answers(fork, near, far)
        pending, held = self.clients_on_first_branch(fork, near)
        fresh = self.heal_fork(fork, near, far, pending, held)
        self.restart("restart", fork, near, far, fresh)
        if self.args.relay == "marrow":  # only Marrow keeps an index that it can rebuild alone
            self.restart("reindex", fork, near, far, fresh, reindex=True)
        self.check_alive()

    # The network and its transactions

    def prepare(self):
        self.prepare_wallets()  # disposable keys and the certificates of the transactions
        net = ["--testnet-magic", self.args.magic]
        self.stake_keys = {side: wallet["stake"] for side, wallet in self.wallets.items()}
        self.stake_keys["common"] = self.cli(
            "conway", "stake-address", "key-hash", "--stake-verification-key-file",
            self.run / "fork/proposer-stake.vkey").strip()
        genesis = self.cli(
            "conway", "address", "build", "--payment-verification-key-file",
            self.run / "testnet/utxo-keys/utxo1/utxo.vkey", *net).strip()
        self.addresses = {"genesis": genesis,
                          **{side: w["address"] for side, w in self.wallets.items()}}
        self.bech32 = {pool: self.cli(
            "conway", "stake-pool", "id", "--cold-verification-key-file",
            self.run / f"testnet/pools-keys/pool{self.producers.index(name) + 1}/cold.vkey"
        ).strip() for pool, name in self.pools.items()}
        if self.builtin:
            self.ogmios = BuiltIn()
        else:
            self.ogmios = self.endpoints["relay"] = clients_flow.Endpoint(
                self.run, "relay", self.socket("relay"), self.config / "relay.json",
                self.executable, OGMIOS_PORT)
        self.require("Ogmios of the node under test serves",
                     self.wait(lambda: self.ogmios_tip() is not None, 90))

    def holds_tx(self, name, label):
        return holder(self.chain(name), self.txids[label]) is not None

    def warm_up(self):
        """Into epoch 1, so that an epoch is complete, then the common transaction."""
        nodes = [*self.producers, *clients_flow.RELAYS]

        def in_step():
            chain = self.chain("control")
            return (len(chain) >= self.args.k + 3 and chain[-1]["slot"] >= self.args.epoch
                    and len({self.tip(name) for name in nodes}) == 1)

        self.require("the node under test and the control follow the producers into epoch 1",
                     self.wait(in_step, self.args.epoch + 90),
                     {name: (len(self.chain(name)), self.tip(name)) for name in nodes})
        path, self.txids["common"] = self.build(
            "common", [], [self.proposer["certificate"]], [self.proposer["signer"]])
        self.submit(path, self.producers)
        self.require("every node takes a block with the common transaction", self.wait(
            lambda: all(self.holds_tx(name, "common") for name in nodes), 60))

    def silence(self, names):
        """Stop the forging of `names` and wait until each node has read that."""
        offsets = {name: self.nodes[name].log.stat().st_size for name in names}
        self.forging(names, False)
        self.require(f"{', '.join(names)}: forging stops", self.wait(lambda: all(
            b"Disabling block forging" in self.nodes[name].log.read_bytes()[offsets[name]:]
            for name in names), 20))

    def take_fork(self):
        """Cut producers 2 and 3 off and give each side a transaction that spends the same output.
        Stop producer 1 once its branch has two blocks or more with its transaction, and the
        others once theirs is two blocks longer: (fork block, first chain, replacement)."""
        with self.quiet() as fork:
            height = len(self.chain("control"))
            built = {}
            for side, wallet in self.wallets.items():
                built[side], self.txids[side] = self.build(
                    side, [f"{wallet['address']}+{AMOUNT}"], wallet["certificates"],
                    wallet["signers"], wallet["extra"])
            for name in self.far:
                for link in self.links[name]:
                    link.rule = forkproof.partitioned
            self.log(f"cut {', '.join(self.far)} off the node under test and the control")
            self.submit(built["near"], [*self.near, "control"])
            self.submit(built["far"], self.far)
        self.common = height  # the blocks that both branches hold
        first, other = [*self.near, "control"], self.far

        def branch(name):
            return self.chain(name)[height:]

        self.shape("the first branch holds its transaction under two blocks or more", self.wait(
            lambda: len(branch("control")) >= 2 and holder(branch("control"), self.txids["near"]),
            60), len(branch("control")))
        self.silence(self.near)
        self.settle(first, quiet=1, limit=10)
        need = len(branch("control")) + 2
        deadline, submitted = time.monotonic() + 60, time.monotonic()
        while not (len(branch(other[0])) >= need and holder(branch(other[0]), self.txids["far"])):
            self.check_alive()
            if time.monotonic() > deadline:
                raise forkproof.Inconclusive(f"no replacement of {need} blocks with its "
                                             "transaction in time")
            # A slot battle of producers 2 and 3 can orphan the far transaction.
            if time.monotonic() - submitted > 5 and not holder(branch(other[0]), self.txids["far"]):
                self.submit(built["far"], other)
                submitted = time.monotonic()
            time.sleep(0.05)
        self.silence(other)
        self.shape("each side rests at one tip", self.settle([*first, *other], quiet=1, limit=10)
                   and all(len({self.tip(name) for name in side}) == 1 for side in (first, other)),
                   {name: self.tip(name) for name in [*first, *other]})
        near, far = self.chain("control"), self.chain(other[0])
        # A node cannot check headers of another branch 3k/f slots past the fork block.
        horizon = fork["slot"] + 3 * self.args.k / self.args.f
        self.shape("the replacement parts at the fork block, is longer within the forecast horizon "
                   "and abandons at most k-2 blocks",
                   cluster.common_prefix(near, far) == height
                   and len(near) - height <= self.args.k - 2
                   and sum(b["slot"] < horizon for b in far) > len(near),
                   {"near": [b["slot"] for b in near[height:]],
                    "far": [b["slot"] for b in far[height:]]})
        self.require("the node under test holds the control's first branch", self.wait(
            lambda: self.hashes("relay") == [b["hash"] for b in near], 10), self.tip("relay"))
        self.results["fork"] = {"fork_point": point(fork), "first_branch_blocks": len(near) - height,
                                "replacement_blocks": len(far) - height}
        return fork, near, far

    # Ogmios

    def open_session(self):
        session = self.ogmios.session(timeout=120)
        self.sessions.append(session)
        return session

    def ask(self, session, method, params=None):
        reply = session.call(method, params)
        if "result" not in reply:
            self.require(f"Ogmios answers {method}", False, reply.get("error"))
        return reply["result"]

    def ogmios_tip(self):
        try:
            return self.ogmios.call("queryNetwork/tip").get("result")
        except (OSError, ValueError, ogmios.ClientError):
            return None

    def forwards(self, session, count):
        """The blocks of the next `count` roll forwards and the tip that the last one names."""
        blocks, tip = [], None
        for _ in range(count):
            result = self.ask(session, "nextBlock")
            if result["direction"] != "forward":
                self.require("the client rolls forward", False, result)
            blocks.append(result["block"])
            tip = result["tip"]
        return blocks, tip

    def same_blocks(self, name, blocks, chain):
        """The blocks after the fork point against those that the observer of `chain` recorded."""
        got = [ogmios_identity(block) for block in blocks]
        want = [observed_identity(chain, i) for i in range(self.common, len(chain))]
        return self.check(name, got == want, {"got": got[-3:], "want": want[-3:]})

    def held_questions(self):
        """What an acquired state answers: Ogmios 7 answers queryNetwork from it too."""
        queries = [(method, method, None) for method in (
            "queryNetwork/tip", "queryNetwork/blockHeight", "queryLedgerState/tip",
            "queryLedgerState/epoch", "queryLedgerState/protocolParameters",
            "queryLedgerState/stakePools", "queryLedgerState/governanceProposals",
            "queryLedgerState/treasuryAndReserves")]
        return queries + [
            ("utxo", "queryLedgerState/utxo", {"addresses": list(self.addresses.values())}),
            ("rewardAccountSummaries", "queryLedgerState/rewardAccountSummaries",
             {"keys": list(self.stake_keys.values())})]

    def ogmios_now(self):
        """The held questions, asked of the current state on a new session."""
        with self.ogmios.session() as session:
            return {label: clients_flow.answer(session, method, params)
                    for label, method, params in self.held_questions()}

    def ledger_facts(self, answers):
        """What the answers to the held questions say about the branches."""
        rewards = answers["rewardAccountSummaries"]
        proposals = [row["proposal"] for row in answers["queryLedgerState/governanceProposals"]]
        return {
            "tip": answers["queryLedgerState/tip"],
            "utxo": ada_outputs(answers["utxo"]),
            "delegations": {side: delegate(rewards, self.stake_keys[side])
                            for side in ("near", "far")},
            "proposals": [f"{p['transaction']['id']}#{p['index']}" for p in proposals],
        }

    def ledger_truth(self, tip):
        """ledger_facts of the control at its tip `tip`, from the stock CLI and node socket."""
        node = ["--testnet-magic", self.args.magic, "--socket-path", self.socket("control")]
        funds = json.loads(self.cli(
            "conway", "query", "utxo", *[a for address in self.addresses.values()
                                         for a in ("--address", address)], "--output-json", *node))
        delegations = {}
        for side in ("near", "far"):
            found = json.loads(self.cli("conway", "query", "stake-address-info", "--address",
                                        self.stake_addresses[side], *node))
            delegations[side] = (found[0].get("delegation", found[0].get("stakeDelegation"))
                                 if found else None)
        # Ogmios 7 reads the live actions of GetGovState. The 6.8 control uses GetProposals,
        # the snapshot at the last epoch boundary, as does the CLI's query proposals.
        query = "govState" if self.builtin else "proposals"
        with probes.session(self.socket("control"), self.args.magic, probes.point_of(tip)) as client:
            raw = client.result(probes.CONWAY, gov_compare.QUERIES[query])
        result = gov_compare.DECODERS[query](n2c.decode(raw))
        proposals = result["proposals"] if self.builtin else result
        return {
            "tip": point(tip),
            "utxo": {ref: (row["address"], row["value"]["lovelace"]) for ref, row in funds.items()},
            "delegations": delegations,
            "proposals": proposals["order"],
        }

    def clients_on_first_branch(self, fork, near):
        """A chain client that waits at the first tip and a ledger client that holds it."""
        awaiting = self.open_session()
        found = self.ask(awaiting, "findIntersection", {"points": [point(fork)]})
        back = self.ask(awaiting, "nextBlock")
        self.require("awaiting client: it intersects at the fork point and rolls back to it",
                     found["intersection"] == point(fork) and back["direction"] == "backward"
                     and back["point"] == point(fork), [found, back])
        blocks, _ = self.forwards(awaiting, len(near) - self.common)
        self.same_blocks("awaiting client: it reads the first branch as the control holds it",
                         blocks, near)
        pending = Pending(awaiting)
        pending.join(1)
        self.require("awaiting client: its next request waits at the first tip",
                     pending.is_alive(), pending.reply)
        try:
            held = clients_flow.Held(self.ogmios, point(near[-1]), self.held_questions())
        except cluster.Failure as error:
            self.require("held client: it acquires the first tip", False, str(error))
        self.views.append(held)
        self.require("held client: every query answers on the first branch",
                     not clients_flow.refused(held.before), held.before)
        self.same("held client: the state of the first branch is the control's",
                  self.ledger_facts(held.before), self.ledger_truth(near[-1]))
        return pending, held

    def heal_fork(self, fork, near, far, pending, held):
        """The heal, as both clients and Blockfrost see it; returns the answers of the held
        client after its release."""
        relays = clients_flow.RELAYS
        marks = {name: len(self.observers[name].rollbacks) for name in relays}
        poller = self.poll() if self.builtin else None
        if poller:
            self.wait(lambda: poller.rounds >= 1, 60)
        loads = self.start_loads((point(near[-1]), held))
        self.require("awaiting client: it still waits at the heal", pending.is_alive(),
                     pending.reply)
        healed = time.monotonic()
        for name in self.far:
            for link in self.links[name]:
                link.deliver()
        self.log("healed")
        pending.join(60)
        back = (pending.reply or {}).get("result", {})
        self.require("awaiting client: the waiting request rolls it back to the fork point",
                     back.get("direction") == "backward" and back.get("point") == point(fork),
                     pending.reply)
        blocks, tip = self.forwards(pending.session, len(far) - self.common)
        self.same_blocks("awaiting client: it gets the control's replacement blocks and no other",
                         blocks, far)
        self.check("awaiting client: the last roll forward names the replacement tip",
                   tip == {**point(far[-1]), "height": far[-1]["block"]}, tip)
        hashes = [b["hash"] for b in far]
        self.require("the control and the node under test switch to the replacement", self.wait(
            lambda: all(self.hashes(name) == hashes for name in relays), 30),
            {name: self.tip(name) for name in relays})
        depths = {name: self.observers[name].rollbacks[marks[name]:] for name in relays}
        self.check("the node under test and the control roll the first branch back once",
                   depths == dict.fromkeys(relays, [len(near) - self.common]), depths)

        self.same("held client: the state of the abandoned branch answers as before",
                  held.answers(), held.before)
        released = self.ask(held.session, "releaseLedgerState")
        self.check("held client: it releases the state", released == {"released": "ledgerState"},
                   released)
        fresh = held.answers()
        self.require("held client: every query answers after the release",
                     not clients_flow.refused(fresh), fresh)
        self.same("held client: after the release it answers as the control's replacement",
                  self.ledger_facts(fresh), self.ledger_truth(far[-1]))
        self.same("held client: after the release it answers as a new session", fresh,
                  self.ogmios_now())
        again = held.session.call("acquireLedgerState", {"point": point(near[-1])})
        self.check("held client: the abandoned tip cannot be acquired again",
                   again.get("error", {}).get("code") == 2000, again)
        with self.ogmios.session() as session:
            late = session.call("findIntersection", {"points": [point(near[-1])]})
        self.check("a new client does not intersect at the abandoned tip",
                   late.get("error", {}).get("code") == 1000, late)
        self.results["switch"] = {"rolled_back_after_s": round(pending.at - healed, 3)}
        if poller:
            self.converge("switch", far, self.routes)
            _, current = self.chains(near, far, switch=True)
            self.judge("switch", self.finish(poller), current, switched=pending.at)
            self.answers_before = self.snapshot(far)
        self.judge_loads("switch", loads, near, far, switched=pending.at)
        return fresh

    # Restarts

    def restart(self, label, fork, near, far, fresh, reindex=False):
        """Stop the node under test with SIGINT and start it again, with `reindex` without its
        Blockfrost index; it must answer as before."""
        loads = self.start_loads()
        node = self.nodes.pop("relay")
        stopped = time.monotonic()
        node.stop()
        status = node.process.returncode
        self.require(f"{label}: the node under test stops on SIGINT", status != -signal.SIGKILL,
                     status)
        if reindex:
            self.delete_index()
        node.log.rename(node.folder / f"node-before-{label}.log")
        began = time.monotonic()
        node.start()
        self.nodes["relay"] = node
        poller = self.poll() if self.builtin else None
        self.listening("relay", cluster.RELAY_PORT)
        self.require(f"{label}: Ogmios serves the replacement tip again",
                     self.wait(lambda: self.ogmios_tip() == point(far[-1]), 120),
                     self.ogmios_tip())
        served = self.converge(label, far, self.routes) if poller else time.monotonic()
        self.results.setdefault(label, {})["served_again_after_s"] = round(served - began, 2)
        if poller:
            self.judge(label, self.finish(poller), [far], down=True)
        self.same(f"{label}: a new Ogmios session answers as before", self.ogmios_now(), fresh)
        self.follow_again(label, fork, near, far)
        if self.builtin:
            after = self.snapshot(far)
            differ = {path: [before, after.get(path)]
                      for path, before in self.answers_before.items() if before != after.get(path)}
            self.check(f"{label}: every Blockfrost answer is as before", not differ,
                       dict(list(differ.items())[:3]))
        if reindex:
            self.check("reindex: the node under test keeps an index at <database>/blockfrost again",
                       (self.run / "relay/db/blockfrost").is_dir())
        self.judge_loads(label, loads, near, far, down=(stopped, served))

    def follow_again(self, label, fork, near, far):
        """A client with the abandoned checkpoint comes back and follows the replacement."""
        try:
            follower = clients_flow.Follower(self.ogmios, [point(near[-1]), point(fork)])
        except cluster.Failure as error:
            self.require(f"{label}: a client with the abandoned checkpoint intersects", False,
                         str(error))
        self.followers[label] = follower
        self.require(f"{label}: a client with the abandoned checkpoint intersects",
                     follower.intersection == point(fork), follower.intersection)
        self.wait(lambda: follower.position() == far[-1]["hash"], 30)
        self.same_blocks(f"{label}: that client follows the replacement", follower.blocks() or [],
                         far)
        self.followers.pop(label).stop()

    def delete_index(self):
        """Remove Marrow's Blockfrost index, <database_path>/blockfrost, and nothing else."""
        database = self.run / "relay/db"
        index = database / "blockfrost"
        run = os.path.realpath(self.run)
        mounts = [line.split() for line in Path("/proc/self/mountinfo").read_text().splitlines()]
        private = any(fields[4] == run and fields[fields.index("-") + 1] == "tmpfs"
                      for fields in mounts)
        found = sorted(index.iterdir()) if index.is_dir() and not index.is_symlink() else []
        self.require(
            "the Blockfrost index is a directory of history indexes on the run's own tmpfs",
            found and all(e.is_dir() and not e.is_symlink()
                          and re.fullmatch("history-v[0-9]+", e.name) for e in found)
            and "relay" not in self.nodes and private
            and index.resolve() == Path(run) / "relay/db/blockfrost"
            and index.lstat().st_dev == self.run.stat().st_dev,
            {"tmpfs": private, "index": [e.name for e in found],
             "database": sorted(p.name for p in database.iterdir())})
        kept = sorted(p.name for p in database.iterdir() if p != index)
        shutil.rmtree(index)
        self.require("only the Blockfrost index is gone from the database",
                     sorted(p.name for p in database.iterdir()) == kept, kept)
        self.results["reindex"] = {"removed": [e.name for e in found]}

    # Blockfrost

    def build_routes(self, fork, near, far):
        start, span, common = self.start, self.args.epoch, self.common
        epoch = fork["slot"] // span
        known = set(self.txids.values())
        near_tx, far_tx = self.txids["near"], self.txids["far"]

        def facts(chain, i):  # what an answer says of the block chain[i], i > 0
            b = chain[i]
            after = chain[i + 1]["hash"] if i + 1 < len(chain) else None
            return (b["hash"], b["block"], b["slot"], len(b["txs"]), chain[i - 1]["hash"], after,
                    chain[-1]["block"] - b["block"])

        def block(h):
            def truth(chain):
                i = next((i for i, b in enumerate(chain) if b["hash"] == h), None)
                return ABSENT if i is None else facts(chain, i)
            return truth

        def after_fork(chain):  # every row of one chain at its tip
            if len(chain) < common:
                return ABSENT
            return [facts(chain, i) for i in range(common, len(chain))]

        def read_block(r):
            return (r["hash"], r["height"], r["slot"], r["tx_count"], r["previous_block"],
                    r["next_block"], r["confirmations"])

        def block_txs(h):
            return lambda chain: next((b["txs"] for b in chain if b["hash"] == h), ABSENT)

        def tx(txid):
            def truth(chain):
                b = holder(chain, txid)
                return ABSENT if b is None else (
                    txid, b["hash"], b["block"], b["slot"], b["txs"].index(txid),
                    start + b["slot"])
            return truth

        def read_tx(r):
            return (r["hash"], r["block"], r["block_height"], r["slot"], r["index"],
                    r["block_time"])

        def rows(chain, txids):  # an address's history, oldest first
            return [(t, b["block"], i, start + b["slot"])
                    for b in chain for i, t in enumerate(b["txs"]) if t in txids]

        def read_rows(r):
            return [(e["tx_hash"], e["block_height"], e["tx_index"], e["block_time"]) for e in r]

        def utxos(txid):
            def truth(chain):
                b = holder(chain, txid)
                return ABSENT if b is None else [(txid, 0, AMOUNT, b["hash"])]
            return truth

        def read_utxos(r):
            return [(u["tx_hash"], u["output_index"], lovelace(u["amount"]), u["block"])
                    for u in r]

        def minted(issuer):
            return lambda chain: [b["hash"] for b in reversed(chain) if b["issuer"] == issuer][:100]

        def latest_epoch(chain):
            number = chain[-1]["slot"] // span
            found = [b for b in chain if b["slot"] // span == number]
            return (number, len(found), sum(len(b["txs"]) for b in found),
                    start + found[0]["slot"], start + found[-1]["slot"])

        genesis, near_address, far_address = (self.addresses[n]
                                              for n in ("genesis", "near", "far"))
        routes = {
            "latest block": Question("/blocks/latest", lambda c: block(c[-1]["hash"])(c),
                                     read_block),
            "first tip": Question(f"/blocks/{near[-1]['hash']}", block(near[-1]["hash"]),
                                  read_block),
            "replacement tip": Question(f"/blocks/{far[-1]['hash']}", block(far[-1]["hash"]),
                                        read_block),
            "blocks after the fork": Question(
                f"/blocks/{fork['hash']}/next?count=100", after_fork,
                lambda r: [read_block(e) for e in r]),
            "near block transactions": Question(
                f"/blocks/{holder(near, near_tx)['hash']}/txs",
                block_txs(holder(near, near_tx)["hash"]), list),
            "far block transactions": Question(
                f"/blocks/{holder(far, far_tx)['hash']}/txs",
                block_txs(holder(far, far_tx)["hash"]), list),
            "common tx": Question(f"/txs/{self.txids['common']}", tx(self.txids["common"]),
                                  read_tx),
            "near tx": Question(f"/txs/{near_tx}", tx(near_tx), read_tx),
            "far tx": Question(f"/txs/{far_tx}", tx(far_tx), read_tx),
            "genesis history": Question(
                f"/addresses/{genesis}/transactions?order=desc&count=100",
                lambda c: rows(c, known)[::-1],
                lambda r: [e for e in read_rows(r) if e[0] in known]),
            "near history": Question(f"/addresses/{near_address}/transactions",
                                     lambda c: rows(c, {near_tx}) or ABSENT, read_rows),
            "far history": Question(f"/addresses/{far_address}/transactions",
                                    lambda c: rows(c, {far_tx}) or ABSENT, read_rows),
            "near utxos": Question(f"/addresses/{near_address}/utxos", utxos(near_tx), read_utxos),
            "far utxos": Question(f"/addresses/{far_address}/utxos", utxos(far_tx), read_utxos),
            "latest epoch": Question(
                "/epochs/latest", latest_epoch,
                lambda r: (r["epoch"], r["block_count"], r["tx_count"], r["first_block_time"],
                           r["last_block_time"])),
            "epoch blocks": Question(
                f"/epochs/{epoch}/blocks?order=desc&count=100",
                lambda c: [b["hash"] for b in reversed(c) if b["slot"] // span == epoch][:100],
                list),
        }
        for pool, name in self.pools.items():
            routes[f"{name} blocks"] = Question(
                f"/pools/{self.bech32[pool]}/blocks?order=desc&count=100", minted(pool), list)
        for side, txid in (("near", near_tx), ("far", far_tx)):
            pool = self.bech32[self.wallets[side]["pool"]]
            routes[f"{side} account"] = Question(
                f"/accounts/{self.stake_addresses[side]}",
                lambda c, t=txid, p=pool: ("pool", p) if holder(c, t) else ABSENT,
                lambda r: ("pool", r["pool_id"]))
            routes[f"{side} pool updates"] = Question(
                f"/pools/{pool}/updates?order=desc&count=100",
                lambda c, t=txid: [t] if holder(c, t) else [],
                lambda r: [u["tx_hash"] for u in r if u["tx_hash"] in known])
        routes["governance proposals"] = Question(
            "/governance/proposals?order=desc&count=100",
            lambda c: [near_tx] if holder(c, near_tx) else [],
            lambda r: [p["tx_hash"] for p in r if p["tx_hash"] in known])
        return routes

    def first_answers(self, fork, near, far):
        self.results["blockfrost"] = {}
        self.routes = self.build_routes(fork, near, far)
        self.converge("first branch", near, self.routes)

    def converge(self, label, chain, routes, limit=120):
        """Wait until every route answers as `chain` and return the time then. With Dingo,
        whose difference does not stop the run: the time from which the routes that still
        differ after `limit` were the only ones, when it answered all that it ever does."""
        every = self.args.relay == "dingo"  # a difference of Dingo's names every route
        wrong, since = {}, time.monotonic()

        def ready():
            nonlocal since
            before = set(wrong)
            wrong.clear()
            for name, question in routes.items():
                status, body = get(question.path)
                got, truth = seen(question, status, body), question.truth(chain)
                if got != truth:
                    wrong[name] = {"status": status, "answer": got, "truth": truth}
                    if not every:
                        break
            if set(wrong) != before:
                since = time.monotonic()
            return not wrong

        found = self.wait(ready, limit)
        self.expect(f"{label}: Blockfrost answers as the control's chain", found, wrong)
        return time.monotonic() if found else since

    def poll(self):
        poller = Poller(self.routes)
        self.pollers.append(poller)
        return poller

    def finish(self, poller):
        """Stop `poller` after two more rounds, so that each route was asked once more."""
        rounds = poller.rounds + 2
        self.wait(lambda: poller.rounds >= rounds, 60)
        poller.stop()
        return poller.samples

    def judge(self, label, samples, chains, switched=None, down=False):
        """Each sample, in the order sent, must be 503, with `down` no connection, or the truth
        of one of `chains`, the oldest first, that is not older than one answered before; after
        `switched` the first chain no longer counts."""
        truths = {name: [q.truth(chain) for chain in chains] for name, q in self.routes.items()}
        floor, counts, bad = 0, collections.Counter(), []
        for name, sent, status, body in samples:
            if switched is not None and sent >= switched:
                floor = max(floor, 1)
            if status == 503 or (status is None and down):
                counts["503" if status else "no connection"] += 1
                continue
            got = seen(self.routes[name], status, body)
            fits = [i for i, truth in enumerate(truths[name]) if truth == got]
            if not fits or fits[-1] < floor:
                bad.append({"route": name, "verdict": "stale" if fits else "wrong",
                            "status": status, "answer": got})
                continue
            floor = max(floor, fits[0])
            if len(chains) == 1:
                counts["answered"] += 1
            else:
                counts["first branch" if fits[-1] == 0 else
                       "replacement" if fits[0] else "either"] += 1
        self.results["blockfrost"][label] = dict(counts)
        if bad and self.args.relay == "dingo":
            differing = self.results["blockfrost"][label]["differing_routes"] = {}
            for entry in bad:
                found = differing.setdefault(entry["route"], {
                    "reads": 0, "verdict": entry["verdict"], "status": entry["status"],
                    "answer": json.dumps(entry["answer"], default=str)[:200]})
                found["reads"] += 1
        self.check(f"{label}: every Blockfrost answer is 503 or of a current chain, never of an "
                   "earlier one", not bad, bad[:3])

    # The fixed-rate readers of --load

    def chains(self, near, far, switch):
        """(older, current), each from the oldest: the real chains that no read may answer any
        more, and those that it may: over the switch the first branch and each prefix of the
        replacement at least as long, after it the replacement."""
        shortest = len(near) if switch else len(far)
        older = [near[:n] for n in range(1, len(near) + (not switch))]
        older += [far[:n] for n in range(self.common, shortest)]
        first = [near] if switch else []
        return older, first + [far[:n] for n in range(shortest, len(far) + 1)]

    def current_questions(self):
        """What the fixed-rate Ogmios readers ask: the tip, and what the sides' transactions
        made, which tells the branches apart."""
        sides = ("near", "far")

        def tip(chain):
            return point(chain[-1])

        def paid(chain):
            return {f"{self.txids[side]}#0": (self.addresses[side], AMOUNT)
                    for side in sides if holder(chain, self.txids[side])}

        def delegated(chain):
            return [self.bech32[self.wallets[side]["pool"]] if holder(chain, self.txids[side])
                    else None for side in sides]

        return {
            "tip": Question(("queryNetwork/tip", None), tip, lambda r: r),
            "ledger tip": Question(("queryLedgerState/tip", None), tip, lambda r: r),
            "block height": Question(("queryNetwork/blockHeight", None),
                                     lambda chain: chain[-1]["block"], lambda r: r),
            "utxo": Question(
                ("queryLedgerState/utxo", {"addresses": [self.addresses[s] for s in sides]}),
                paid, ada_outputs),
            "delegations": Question(
                ("queryLedgerState/rewardAccountSummaries",
                 {"keys": [self.stake_keys[s] for s in sides]}),
                delegated, lambda r: [delegate(r, self.stake_keys[s]) for s in sides]),
        }

    def start_loads(self, acquired=None):
        """With --load, {surface: fixed-rate readers}, which have read for SUSTAIN seconds.
        `acquired`: (point, held client) to add a reader of the state at that point."""
        if self.args.load is None:
            return {}
        rate = self.args.load
        loads = {"ogmios": switch_readers.ogmios_readers(self.current_questions(), rate)}
        if self.builtin:
            loads["blockfrost"] = switch_readers.blockfrost_readers(
                self.routes, rate, seen, "blocks after the fork")
        if acquired:
            at, first = acquired
            try:
                held = clients_flow.Held(self.ogmios, at, first.asked)
            except cluster.Failure as error:
                self.require("held reader: it acquires the first tip", False, str(error))
            self.views.append(held)
            self.same("held reader: it acquires the state of the held client", held.before,
                      first.before)
            questions = {label: Question((method, params),
                                         lambda _, value=first.before[label]: value, lambda r: r)
                         for label, method, params in first.asked}
            loads["held"] = switch_readers.held_reader(held.session, questions, rate)
        self.loads += loads.values()
        self.pause(SUSTAIN)
        return loads

    def judge_loads(self, label, loads, near, far, switched=None, down=None):
        """Stop the --load readers SUSTAIN seconds from now and check their reads. The held
        reader has one chain, the first branch. `down`: (from, until) the node was stopped."""
        if not loads:
            return
        self.pause(SUSTAIN)
        older, current = self.chains(near, far, switch=switched is not None)
        found = self.results.setdefault("readers", {}).setdefault(label, {})
        for surface, readers in loads.items():
            records = readers.finish()["records"]
            old, real = (0, [near]) if surface == "held" else (len(older), older + current)
            truths = {name: [q.truth(chain) for chain in real]
                      for name, q in readers.questions.items()}
            counts, bad = switch_readers.verdicts(
                records, truths, old, None if surface == "held" else switched, down)
            found[surface] = counts
            if surface == "held":
                self.check(f"{label}: every read of the held state answers as acquired",
                           counts["accepted"] and not bad and not counts["unavailable"],
                           {"counts": counts, "bad": bad})
                continue
            self.check(f"{label}: every sustained {surface} read is of one current chain or a "
                       "transient refusal", not bad, bad)
            if switched is None:
                self.check(f"{label}: the sustained {surface} readers read the replacement",
                           counts["accepted"], counts)
            else:
                self.check(f"{label}: the sustained {surface} readers read both branches",
                           counts["first branch"] and counts["replacement"], counts)

    def detail_paths(self, chain):
        """The routes, and the details of every block, transaction, address, account and pool."""
        epoch = self.results["fork"]["fork_point"]["slot"] // self.args.epoch
        paths = [question.path for question in self.routes.values()]
        for block in chain:
            paths.append(f"/blocks/{block['hash']}")
            if block["txs"]:
                paths.append(f"/blocks/{block['hash']}/txs")
        for txid in (self.txids["common"], self.txids["far"]):
            paths += [f"/txs/{txid}/{part}"
                      for part in ("utxos", "stakes", "delegations", "pool_updates")]
        for address in self.addresses.values():
            paths += [f"/addresses/{address}", f"/addresses/{address}/total"]
        paths.append(f"/addresses/{self.addresses['genesis']}/utxos")
        for stake in self.stake_addresses.values():
            paths += [f"/accounts/{stake}", f"/accounts/{stake}/delegations",
                      f"/accounts/{stake}/registrations"]
        for pool in self.bech32.values():
            paths += [f"/pools/{pool}", f"/pools/{pool}/history", f"/pools/{pool}/delegators"]
        return paths + [
            "/pools", f"/epochs/{epoch - 1}", f"/epochs/{epoch}", f"/epochs/{epoch - 1}/blocks",
            f"/epochs/{epoch - 1}/parameters", "/epochs/latest/parameters",
            "/governance/proposals", "/governance/dreps", "/network", "/network/eras", "/genesis"]

    def snapshot(self, chain):
        """{path: (status, body)} of the details of `chain`."""
        paths, found = self.detail_paths(chain), {}

        def ready():
            for path in paths:
                if found.get(path, (503,))[0] == 503:
                    found[path] = get(path)
            return all(status != 503 for status, _ in found.values())

        self.wait(ready, 60)
        failed = {path: answer for path, answer in found.items() if answer[0] not in (200, 404)}
        self.expect("Blockfrost answers every detail route", not failed,
                    dict(list(failed.items())[:3]))
        return found

    def close(self):
        for poller in self.pollers:
            poller.stopping.set()
        for readers in self.loads:
            readers.stop.set()
        for session in self.sessions:
            try:
                session.socket.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            session.socket.close()
        super().close()

    def keep(self, target, report):
        super().keep(target, report)
        for name, copy in (("node-before-reindex.log", "relay-before-reindex.log"),
                           ("dingo.yaml", "dingo.yaml")):
            if (path := self.run / "relay" / name).is_file():
                shutil.copyfile(path, target / copy)


def inside(args, run):
    """Runs in the private namespaces."""
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.mount(b"tmpfs", os.fsencode(run), b"tmpfs", 0, b"mode=700,size=4g"):
        raise cluster.Failure(f"cannot mount a tmpfs: {os.strerror(ctypes.get_errno())}")
    libc.prctl(47, 4, 0, 0, 0)  # PR_CAP_AMBIENT_CLEAR_ALL: the nodes get no capabilities
    os.umask(0o077)
    network = argparse.Namespace(
        name="api-switch", producers=3, relay=args.relay, marrow=args.marrow, mode=args.mode,
        scenario="api-switch", k=args.k, f=args.f, epoch=args.epoch, conway_epoch=0,
        magic=args.magic, delay=args.delay, order="minority", depth="k", keep=args.keep,
        load=args.load, tx=False, ogmios=OGMIOS_VERSION, reference_spend=False)
    executable = None
    if args.relay == "stock":
        executable = ogmios.binary(clients_flow.cache(), OGMIOS_VERSION, False)
    elif args.relay == "dingo":
        executable = api_load.control_binary("dingo")
    lab = Switch(network, run, *cluster.pinned_inputs(), executable)
    header = {"relay": args.relay, "mode": args.mode,
              "ogmios": OGMIOS_VERSION if args.relay == "stock" else "built in",
              "node": f"cardano-node {cluster.NODE_RELEASE}", "k": args.k, "f": args.f,
              "epoch_slots": args.epoch, "magic": args.magic, "load_rate": args.load,
              "isolation": forkproof.isolation()}
    report, status = {}, 125
    try:
        if args.relay == "dingo":
            header.update(dingo_version=subprocess.run(
                [executable, "version"], capture_output=True, text=True, timeout=30,
                check=True).stdout.strip(), dingo_release_sha256=reference.DINGO_SHA256)
        lab.execute()
        status = 0 if all(lab.checks.values()) else 1
    except forkproof.Inconclusive as error:
        status, report["inconclusive"] = 2, str(error)
    except forkproof.Stopped:
        status = 1
    except cluster.NodeExit as error:
        lab.log(str(error))
        lab.log_tails()
        if error.name == "relay":
            lab.checks["the node under test stays up"], status = False, 1
        report["error"] = str(error)
    except cluster.Stop as stop:
        status = 128 + stop.signum
    except Exception as error:  # a harness failure still reports what it saw
        lab.log(f"failed: {traceback.format_exc()}")
        lab.log_tails()
        report["error"] = f"{type(error).__name__}: {error}"
    finally:
        for signum in cluster.SIGNALS:
            signal.signal(signum, signal.SIG_IGN)
        lab.close()
    if args.relay == "marrow" and lab.marrow_bin:
        report["marrow_warnings"] = lab.marrow_warnings()
    not_covered = {
        "marrow": NOT_COVERED,
        "stock": ["Blockfrost, its index and its rebuild", *NOT_COVERED],
        "dingo": ["a restart without the Blockfrost index: only Marrow keeps one apart from its "
                  "ledger", "epochs of 4k/f slots or fewer, such as the default of 80 of the other "
                  f"runs: Dingo refuses that genesis (this run: {args.epoch})", *NOT_COVERED],
    }[args.relay]
    report = {"harness": header, **lab.results, "checks": lab.checks, **report,
              "not_covered": not_covered, "pass": status == 0}
    if args.keep and lab.config.is_dir():
        lab.keep(args.keep.resolve(), report)
    print(json.dumps(report, indent=1, default=str), flush=True)
    return status


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--relay", choices=("marrow", "stock", "dingo"), default="marrow")
    parser.add_argument("--mode", choices=("run", "serve"), default="run")
    parser.add_argument("--marrow", type=Path, help="marrow binary or release prefix")
    parser.add_argument("--k", type=int, default=10, help="security parameter")
    parser.add_argument("--f", type=float, default=0.5, help="active slots coefficient")
    parser.add_argument("--epoch", type=int, help="epoch length in slots (default 80; with "
                        "--relay dingo 4k/f + 20)")
    parser.add_argument("--magic", type=int, default=4242)
    parser.add_argument("--delay", type=float, default=0.02, help="one-way delay of each link")
    parser.add_argument("--keep", type=Path, help="copy configurations, logs and the report "
                        "to DIR (never keys or transaction files)")
    parser.add_argument("--load", type=float, nargs="?", const=10.0, metavar="RATE",
                        help="read both APIs with fixed-rate clients over each transition, "
                        "RATE requests a second each (default 10, as api_load.py)")
    args = parser.parse_args(argv)
    if args.relay == "marrow" and not args.marrow:
        parser.error("--relay marrow needs --marrow")
    if args.relay == "stock" and args.mode != "run":
        parser.error("--relay stock needs --mode run")
    if args.relay == "dingo":
        if args.marrow or args.mode != "run":
            parser.error("--relay dingo takes no --marrow and no --mode: it runs dingo serve")
        args.mode = "serve"
    if args.epoch is None:
        args.epoch = int(4 * args.k / args.f) + 20 if args.relay == "dingo" else 80
    if args.magic in cluster.PUBLIC_MAGICS:
        parser.error("use a private network magic")
    if args.load is not None and not 0.1 <= args.load <= 50:
        parser.error("--load must be 0.1 to 50")
    args.marrow = args.marrow and args.marrow.resolve()
    return args


def main(argv):
    args = parse_args(argv)
    if cluster.MOUNT_MARK in os.environ:
        return inside(args, Path(os.environ.pop(cluster.MOUNT_MARK)))
    cluster.pinned_inputs()  # fetches the inputs once, while there is still a network
    if args.relay == "stock":
        ogmios.binary(clients_flow.cache(), OGMIOS_VERSION, False)
    elif args.relay == "dingo":
        api_load.control_binary("dingo")
    mount = tempfile.mkdtemp(prefix="marrow-apiswitch.")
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
