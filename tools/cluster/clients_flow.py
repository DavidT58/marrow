#!/usr/bin/env python3
"""External Ogmios as the client of a live, changing chain through Marrow (M5).

    clients_flow.py --marrow PATH [--relay marrow|stock] [--ogmios 6.8.0|6.10.0|6.15.0]
                    [--mode run|serve] [--reference-spend] [--keep DIR]

The private network of tools/forkproof: loopback only, disposable keys on a tmpfs, the pinned
cardano-node 10.5.3, Conway from genesis at protocol 10 and three stock block producers. The
node under test (Marrow; with --relay stock a stock node, the control run of this harness) and
an unmodified stock control each follow every producer through proxies of their own. The pinned
external Ogmios runs on the node socket of both, and once on producer 2 for the other side of a
partition. The stock CLI builds and signs every transaction; Ogmios submitTransaction sends it.
`tools/clients/check.py --fetch` gets the Ogmios releases; the run itself is offline.

Ogmios 6.15.0 speaks node-to-client 23 only, so with --ogmios 6.15.0 the stock nodes and the CLI
are the pinned cardano-node 11.2.4, with the Alonzo and Conway genesis files that its CLI writes
(node 11 rejects the Apex Conway file) and the Apex Shelley parameters. Each Ogmios is then
also asked the methods that 6.15.0 adds, with a ledger state dump compared byte for byte, and
not the one that it drops.

Each step is checked against the control:
1. Held clients on both Ogmios: a chain follower (findIntersection, then nextBlock all the
   time) and an acquired ledger state; a mempool client on the node under test.
2. A payment and a Plutus V2 mint. The CLI builds the same body through both nodes, both
   Ogmios evaluate it alike and as the CLI does, Ogmios submits it, the mempool client sees it
   and sees it leave, and both followers get the same block with it.
3. A partition of producers 2 and 3. The common side gets two transactions, the other side a
   transaction that spends the same output as one of them, and the longer branch. After the
   heal both followers roll back to the fork point, the abandoned outputs are gone, held states
   answer as before, and a client whose checkpoint is on the abandoned branch intersects at the
   fork point. In run mode the node must leave both abandoned transactions out of its pool.
   In serve mode only the transaction without a conflicting spend must return and reach a block
   on the new branch.
4. The Ogmios processes restart: new followers resume from the old checkpoints.
5. SIGKILL of both nodes under the running Ogmios: the held sessions end alike, Ogmios
   reconnects by itself, followers resume, and another mint is evaluated, submitted and
   included.
6. The whole chain from origin, block by block.

With --reference-spend a short targeted path takes the place of steps 2 to 6. One transaction
locks an output at a script with an inline datum and puts the script into an output of its own.
A second one spends the locked output and reads the script from that output as a reference input.
Both Ogmios evaluate each transaction alike and as the stock CLI does, the Ogmios of the node
under test submits it, both followers give the same block with it, and both Ogmios then hold its
new outputs and the unchanged output with the script, and not the locked one.

stdout: one JSON report. Exit status: 0 all checks pass, 1 a check fails, 2 inconclusive (the
stock chain did not take the shape of the partition: run again), 125 the harness fails.
"""

import argparse
import contextlib
import ctypes
import hashlib
import http.client
import importlib.util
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

HERE = Path(__file__).resolve().parent
TOOLS = HERE.parent
sys.path[:0] = [str(HERE), str(TOOLS / "forkproof")]

import forkproof  # noqa: E402  first: it puts cluster, state, reference and clients on the path
import check  # noqa: E402  how tools/clients compares Ogmios answers
import cluster  # noqa: E402
import genesis11  # noqa: E402  the pinned node 11.2.4 release
import ogmios  # noqa: E402
import peers  # noqa: E402
import reference  # noqa: E402


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# forkproof imported the n2c module of tools/state; this one traces the messages of a client.
tracing = load("clients_n2c", TOOLS / "clients/n2c.py")

RELAYS = ("relay", "control")  # the node under test and the stock control
PORTS = {"relay": 1337, "control": 1338, "other": 1339}
ADA = 1_000_000
SCRIPT = "4e4d01000033222220051200120011"  # a Plutus script that accepts its arguments
TOKEN = "74657374"  # the asset name "test"
MISSING = {"transaction": {"id": "00" * 32}, "index": 0}
LEDGER = tuple(f"queryLedgerState/{name}" for name in (
    "tip", "epoch", "eraStart", "eraSummaries", "protocolParameters",
    "proposedProtocolParameters", "stakePools", "liveStakeDistribution", "rewardsProvenance",
    "treasuryAndReserves", "constitution", "constitutionalCommittee", "governanceProposals"))
NETWORK = ("queryNetwork/tip", "queryNetwork/blockHeight", "queryNetwork/startTime")
DUMP = "queryLedgerState/dump"  # its answer is the file that Ogmios writes
NO_PLUTUS_SPEND = ("Plutus V1 and V3, spending scripts, reference inputs, evaluation with "
                   "additionalUtxo")
NOT_COVERED = [
    "Ogmios over HTTP and queryNetwork/genesisConfiguration (tools/clients/check.py has both)",
    "cardano-cli beyond transaction build and query utxo",
    "submission of invalid, conflicting or repeated transactions to the node under test",
    "a rollback deeper than k or across an epoch boundary, a change of era (Conway from genesis)",
    NO_PLUTUS_SPEND,
    "the built-in APIs of the node under test",
]
# --reference-spend covers a Plutus V2 spend with an inline datum through a reference script.
SPEND_LIMIT = ("Plutus V1 and V3, a datum hash, a script or datum in the witness set, a failed "
               "script, evaluation with additionalUtxo")


def point(block):
    """The Ogmios point of an observed block or of a block of a follower."""
    return {"slot": block["slot"], "id": block.get("hash") or block["id"]}


def tx_ids(block):
    return [tx["id"] for tx in block.get("transactions", [])]


def output_reference(ref):
    txid, index = ref.split("#")
    return {"transaction": {"id": txid}, "index": int(index)}


def outputs(rows):
    """{"txid#index": (address, value)} of a UTxO answer of Ogmios."""
    return {f"{row['transaction']['id']}#{row['index']}": (row["address"], row["value"])
            for row in rows}


def summary(summaries, credential):
    """The reward account summary of `credential`: Ogmios 6.15.0 lists the summaries, 6.8.0 and
    6.10.0 map them by credential."""
    if isinstance(summaries, list):
        return next((entry for entry in summaries if entry["credential"] == credential), None)
    return summaries.get(credential)


def answer(session, method, params=None):
    """An Ogmios answer, with its unordered lists sorted, or its error. A ledger state dump
    answers with the file that Ogmios writes: its size and SHA-256."""
    reply = session.call(method, params)
    if "error" in reply:
        return {"error": reply["error"]}
    if method == DUMP:
        path = Path(params["to"])
        data = path.read_bytes()
        path.unlink()
        return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
    return check.normalize(check.Probe("ogmios", method, []), reply["result"])


def refused(answers):
    return sorted(label for label, value in answers.items()
                  if isinstance(value, dict) and "error" in value)


def ending(session):
    """How a request on `session` ends: the socket paths differ between the two Ogmios."""
    session.socket.settimeout(20)
    try:
        text = f"answered {json.dumps(session.call('queryLedgerState/tip'))}"
    except (ogmios.ClientError, OSError, ValueError) as error:
        text = f"{type(error).__name__}: {error}"
    return re.sub(r"/tmp/[^\s'\"]+", "PATH", text)[:300]


class Endpoint:
    """A pinned external Ogmios on one node socket, through a proxy that names the
    node-to-client messages."""

    def __init__(self, run, label, node_socket, config, executable, port):
        self.label, self.port = label, port
        self.proxy = tracing.Proxy(run / f"{label}-{port}.socket", node_socket)
        self.server = ogmios.Server(executable, self.proxy.path, config, port,
                                    run / f"ogmios-{label}-{port}.log")

    def session(self, timeout=60):
        return ogmios.Session(self.port, timeout)

    def call(self, method, params=None):
        """One request on a connection of its own."""
        with self.session() as session:
            return session.call(method, params)

    def health(self):
        try:
            return self.server.health()[1]
        except (OSError, ValueError, http.client.HTTPException):
            return {}

    def connected(self):
        return self.health().get("connectionStatus") == "connected"

    def close(self):
        self.server.stop()
        self.proxy.close()


class Follower(threading.Thread):
    """A held Ogmios ChainSync client: it intersects, then always asks for the next block."""

    def __init__(self, endpoint, points):
        super().__init__(daemon=True)
        self.session = endpoint.session(timeout=300)
        reply = self.session.call("findIntersection", {"points": points})
        if "result" not in reply:
            self.session.socket.close()
            raise cluster.Failure(f"{endpoint.label}: no intersection: {reply.get('error')}")
        self.intersection = reply["result"]["intersection"]
        self.events, self.lock = [], threading.Lock()
        self.ended, self.stopping = None, False
        self.start()

    def run(self):
        while True:
            try:
                reply = self.session.call("nextBlock")
            except (ogmios.ClientError, OSError, ValueError) as error:
                self.ended = "closed by the client" if self.stopping else \
                    re.sub(r"/tmp/[^\s'\"]+", "PATH", f"{type(error).__name__}: {error}")
                return
            if "result" not in reply:
                self.ended = f"error: {reply.get('error')}"
                return
            with self.lock:
                self.events.append(reply["result"])

    def snapshot(self):
        with self.lock:
            return list(self.events)

    def blocks(self):
        """The blocks after the intersection as the events give them; None after a roll back
        to a point that the client never had."""
        chain = []
        for event in self.snapshot():
            if event["direction"] == "forward":
                chain.append(event["block"])
                continue
            if event["point"] == self.intersection:
                chain.clear()
                continue
            kept = next((i for i, block in enumerate(chain)
                         if point(block) == event["point"]), None)
            if kept is None:
                return None
            del chain[kept + 1:]
        return chain

    def position(self):
        chain = self.blocks()
        if chain is None:
            return None
        if chain:
            return chain[-1]["id"]
        return "origin" if self.intersection == "origin" else self.intersection["id"]

    def stop(self):
        self.stopping = True
        try:
            self.session.socket.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.join(10)
        self.session.socket.close()


class Held:
    """A session that holds the ledger state of one point, and what it first answered."""

    def __init__(self, endpoint, at, asked):
        self.session, self.asked = endpoint.session(timeout=300), asked
        reply = self.session.call("acquireLedgerState", {"point": at})
        if reply.get("result", {}).get("acquired") != "ledgerState":
            raise cluster.Failure(f"{endpoint.label}: cannot hold {at}: {reply}")
        self.before = self.answers()

    def answers(self):
        return {label: answer(self.session, method, params)
                for label, method, params in self.asked}

    def close(self):
        self.session.socket.close()


class Mempool:
    """A held LocalTxMonitor client of Ogmios: acquireMempool waits for the next snapshot."""

    def __init__(self, endpoint):
        self.session = endpoint.session(timeout=300)

    def call(self, method, params=None):
        reply = self.session.call(method, params)
        if "result" not in reply:
            raise cluster.Failure(f"mempool {method}: {reply.get('error')}")
        return reply["result"]

    def count(self):
        self.call("acquireMempool")
        return self.call("sizeOfMempool")["transactions"]["count"]

    def close(self):
        self.session.socket.close()


class Flow(forkproof.Fork):
    """forkproof's partitionable network, with external Ogmios as its clients."""

    node_release = cluster.NODE_RELEASE
    not_covered = ["Ogmios 6.15.0 and cardano-node 11.2.4 (--ogmios 6.15.0)", *NOT_COVERED]

    @staticmethod
    def stock_inputs(run):
        """The pinned node and CLI, their manifest release and the genesis files by era."""
        return cluster.pinned_inputs()

    def __init__(self, args, run, stock, release, apex, executable):
        super().__init__(args, run, stock, release, apex)
        self.executable, self.marrow_env = executable, None
        self.endpoints, self.followers, self.views, self.start_views = {}, {}, [], {}
        self.addresses, self.expected, self.made = {}, {}, []
        self.proxy_errors, self.saved, self.submitted_again_at = [], [], 0.0
        self.returned = False  # the node under test took an abandoned transaction back
        self._producing = True
        if args.reference_spend:
            self.not_covered = ["--reference-spend: the mint, partition, rollback and restarts "
                                "of the default run",
                                *(SPEND_LIMIT if line == NO_PLUTUS_SPEND else line
                                  for line in self.not_covered)]

    def run_argv(self, binary, name, port, config, topology):
        if binary != self.marrow_bin or self.args.mode != "serve":
            return super().run_argv(binary, name, port, config, topology)
        return [binary, "serve", "--cardano-config", config, "--topology", topology,
                "--data-dir", self.run / name / "db", "--socket-path", self.socket(name),
                "--bind-addr", "127.0.0.1", "--port", str(port), "--peer-sharing=false",
                "--storage-mode", "core"]

    def plan(self):
        super().plan()
        del self.nodes["reader"]  # no downstream node: the clients are Ogmios
        if self.args.relay == "stock":
            argv = self.run_argv(self.node_bin, "relay", cluster.RELAY_PORT,
                                 self.config / "relay.json", self.config / "relay-topology.json")
            self.nodes["relay"] = cluster.Node("relay", self.run / "relay", argv,
                                               {"PATH": os.defpath, "HOME": str(self.run)})

    def execute(self):
        self.make_genesis()
        if self.args.relay == "marrow":
            self.prepare_marrow()
        self.plan()
        if self.args.relay == "marrow":
            self.write_manifest()
            self.results["marrow_sha256"] = reference.sha256(self.marrow_bin)
            self.require("marrow check-config accepts the generated chain",
                         self.check_config()["pass"])
        self.nodes["relay"].start()
        self.listening("relay", cluster.RELAY_PORT)
        for name, node in self.nodes.items():
            if name != "relay":
                node.start()
        self.observe()
        self.log(f"{', '.join(self.nodes)} started")
        self.drive()

    def drive(self):
        self.prepare_keys()
        self.warm_up()
        self.first_clients()
        if self.args.reference_spend:
            self.reference_spend()
            return
        self.payment()
        self.script_mint()
        self.check_first_state("after two transactions")
        self.rollback()
        self.client_restart()
        self.server_restart()
        self.full_chain()

    # Network

    def _forge(self, on):
        """Wait for each producer to read the new credentials. A gap between blocks does
        not mean that a producer has acted on SIGHUP yet."""
        if self._producing == on:
            return
        logs = [self.nodes[name].log for name in self.producers]
        pending = {path: path.stat().st_size for path in logs}
        marker = b"Enabling block forging" if on else b"Disabling block forging"
        self.forging(self.producers, on)

        def acknowledged():
            for path, offset in list(pending.items()):
                with path.open("rb") as stream:
                    stream.seek(offset)
                    if marker in stream.read():
                        del pending[path]
            return not pending

        if not self.wait(acknowledged, 20):
            missing = ", ".join(path.parent.name for path in pending)
            raise forkproof.Inconclusive(f"{missing}: no {marker.decode()} notice")
        self._producing = on

    @contextlib.contextmanager
    def quiet(self):
        """No producer forges while the block runs; yields the tip of the relay, the control
        and every producer."""
        nodes = [*self.producers, *RELAYS]
        try:
            for attempt in range(1, 5):
                self._forge(False)
                still = (self.settle(nodes, quiet=1, limit=15)
                         and self.agreed(nodes, limit=5))
                if still or attempt == 4:
                    break
                # Two blocks of one height can part the nodes until the next block.
                self.results.setdefault("quiet_retries", []).append(
                    {name: self.tip(name) for name in nodes})
                self._forge(True)
                self.pause(3)
            self.require("the nodes stand at one tip while no producer forges", still,
                         {name: self.tip(name) for name in nodes})
            yield self.chain("control")[-1]
        finally:
            self._forge(True)

    def warm_up(self):
        """Conway from genesis; a node asks a new peer for transactions after about 60 s."""
        self.wait(lambda: time.time() - self.start >= cluster.TX_AFTER, cluster.TX_AFTER + 60)
        nodes = [*self.producers, *RELAYS]
        self.require("the node under test and the control follow the producers",
                     self.wait(lambda: len(self.chain("control")) >= self.args.k + 3
                               and len({self.tip(name) for name in nodes}) == 1, 90),
                     {name: (len(self.chain(name)), self.tip(name)) for name in nodes})

    # Clients

    def connect(self, generation):
        """A new Ogmios process for the relay, the control and producer 2."""
        for label, node in (("relay", "relay"), ("control", "control"), ("other", self.far[0])):
            self.endpoints[label] = Endpoint(self.run, label, self.socket(node),
                                             self.config / f"{node}.json", self.executable,
                                             PORTS[label] + 10 * generation)
        self.require(f"every Ogmios connects to its node (start {generation + 1})",
                     self.wait(lambda: all(e.connected() for e in self.endpoints.values()), 60),
                     {name: e.health() for name, e in self.endpoints.items()})

    def disconnect(self):
        for follower in self.followers.values():
            follower.stop()
        for held in self.views:
            held.close()
        for endpoint in self.endpoints.values():
            endpoint.close()
            self.proxy_errors += endpoint.proxy.errors
        self.followers, self.views, self.endpoints = {}, [], {}

    def new_followers(self, label, points):
        """New held followers on both nodes; they must intersect at the same point."""
        for follower in self.followers.values():
            follower.stop()
        self.followers = {name: Follower(self.endpoints[name], points) for name in RELAYS}
        found = {name: f.intersection for name, f in self.followers.items()}
        self.require(f"{label}: both followers intersect at the same checkpoint",
                     found["relay"] == found["control"] and found["control"] in points,
                     {"asked": points, "found": found})
        self.results.setdefault("resumed_at_checkpoint", {})[label] = points.index(
            found["control"])

    def hold(self, name, at, asked):
        held = Held(self.endpoints[name], at, asked)
        self.views.append(held)
        return held

    def first_clients(self):
        self.connect(0)
        with self.quiet() as tip:
            self.new_followers("start", [point(tip), "origin"])
            asked = self.questions(network=False)
            self.start_views = {name: self.hold(name, point(tip), asked) for name in RELAYS}
            self.same("start: the relay's Ogmios answers the acquired state as the control's",
                      self.start_views["relay"].before, self.start_views["control"].before)
            self.checkpoint("start", tip)

    def check_first_state(self, label):
        """The state that the first clients acquired before any transaction."""
        found = {}
        for name in RELAYS:
            found[name] = self.start_views[name].answers()
            self.same(f"{label}: the {name} Ogmios answers the first acquired state as at first",
                      found[name], self.start_views[name].before)
        self.same(f"{label}: the relay's Ogmios answers that state as the control's",
                  found["relay"], found["control"])
        self.results.setdefault("blocks_followed_while_first_state_held", {})[label] = len(
            self.followers["control"].blocks())

    # Questions and comparisons

    def questions(self, network=True):
        """(label, method, params) of what a client asks at one point; with `network`, of the
        node itself too, which an acquired state does not hold."""
        addresses = [self.genesis_address, *self.addresses.values()]
        stake = [{"ada": {"lovelace": 1_000 * ADA}}]
        asked = [(method, method, None) for method in LEDGER + (NETWORK if network else ())]
        return asked + [
            ("utxo by address", "queryLedgerState/utxo", {"addresses": addresses}),
            ("utxo by output reference", "queryLedgerState/utxo",
             {"outputReferences": [MISSING, *map(output_reference, self.made)]}),
            ("rewardAccountSummaries", "queryLedgerState/rewardAccountSummaries",
             {"keys": self.stake_keys}),
            ("projectedRewards", "queryLedgerState/projectedRewards",
             {"stake": stake, "keys": self.stake_keys}),
        ]

    def same(self, name, left, right):
        differ = {label: check.difference(right.get(label), left.get(label))
                  for label in left.keys() | right.keys() if left.get(label) != right.get(label)}
        return self.check(name, not differ, differ)

    def checkpoint(self, label, tip):
        """Inside quiet(): the held followers give the stock chain up to `tip`, each query
        answers alike and the run's outputs are where the transactions put them."""
        self.require(f"{label}: both held followers reach the tip", self.wait(
            lambda: all(f.position() == tip["hash"] for f in self.followers.values()), 30),
            {name: f.position() for name, f in self.followers.items()})
        self.check_followers(label, self.followers)
        found = {}
        for name in RELAYS:
            with self.endpoints[name].session() as session:
                found[name] = {key: answer(session, method, params)
                               for key, method, params in self.questions()}
        self.same(f"{label}: the relay's Ogmios answers every query as the control's",
                  found["relay"], found["control"])
        self.check(f"{label}: the control answers every query",
                   not refused(found["control"]), refused(found["control"]))
        self.check_outputs(label, found["control"]["utxo by address"])
        self.results.setdefault("checkpoints", {})[label] = {
            "tip": point(tip), "queries_compared": len(found["control"]),
            "errors": refused(found["control"]),
            "answer_bytes": {k: len(json.dumps(value)) for k, value in found["control"].items()},
            "blocks_after_intersection": len(self.followers["control"].blocks())}
        return found

    def check_followers(self, label, followers):
        truth = [block["hash"] for block in self.chain("control")]
        start = followers["control"].intersection
        if start == "origin":
            expected = truth
        else:
            expected = truth[truth.index(start["id"]) + 1:] if start["id"] in truth else None
        found = {name: follower.blocks() for name, follower in followers.items()}
        ids = {name: blocks and [b["id"] for b in blocks] for name, blocks in found.items()}
        self.check(f"{label}: both followers give the chain that the control node holds",
                   ids["relay"] == ids["control"] == expected is not None,
                   {"control_node": expected and expected[-5:],
                    **{n: v and v[-5:] for n, v in ids.items()}})
        pairs = zip(found["relay"] or (), found["control"] or ())
        different = next(((i, check.difference(b, a)) for i, (a, b) in enumerate(pairs)
                          if a != b), None)
        self.check(f"{label}: both followers give equal blocks",
                   different is None and found["relay"] == found["control"], different)

    def check_outputs(self, label, rows):
        """The run's outputs as the control's Ogmios lists them, against the stock CLI and
        against what the transactions must leave."""
        listed = {ref: entry for ref, entry in outputs(rows).items()
                  if entry[0] in self.addresses.values()}
        addresses = [a for address in self.addresses.values() for a in ("--address", address)]
        stock = {}
        for name in RELAYS:
            found = json.loads(self.cli(
                "conway", "query", "utxo", *addresses, "--output-json", "--testnet-magic",
                self.args.magic, "--socket-path", self.socket(name)))
            stock[name] = {ref: (entry["address"], {
                "ada": {"lovelace": entry["value"]["lovelace"]},
                **{k: v for k, v in entry["value"].items() if k != "lovelace"}})
                for ref, entry in found.items()}
        self.check(f"{label}: the stock CLI reads the same outputs through the node under test",
                   stock["relay"] == stock["control"], stock)
        self.check(f"{label}: Ogmios lists what the stock CLI finds at the run's addresses",
                   listed == stock["control"], {"ogmios": listed, "cli": stock["control"]})
        expected = set().union(*self.expected.values())
        self.check(f"{label}: the run's addresses hold the expected outputs and no other",
                   set(listed) == expected,
                   {"listed": sorted(listed), "expected": sorted(expected)})

    # Transactions

    def prepare_keys(self):
        """Disposable keys, made by the stock CLI, and a Plutus script."""
        self.folder = self.run / "flow"
        self.folder.mkdir()
        net = ["--testnet-magic", self.args.magic]

        def address(vkey):
            return self.cli("conway", "address", "build", "--payment-verification-key-file",
                            vkey, *net).strip()
        self.genesis_key = self.run / "testnet/utxo-keys/utxo1/utxo.skey"
        self.genesis_address = address(self.genesis_key.with_suffix(".vkey"))
        for name in ("wallet", "receiver", "other"):
            stem = self.folder / name
            self.key_pair(stem, "address")
            self.addresses[name] = address(f"{stem}.vkey")
        self.wallet_key = self.folder / "wallet.skey"
        # A stake credential that the payment registers and delegates: certificate state that
        # clients read before and after.
        stake = self.folder / "wallet-stake"
        self.key_pair(stake, "stake-address")
        self.stake_signer = f"{stake}.skey"
        self.stake_key = self.cli("conway", "stake-address", "key-hash",
                                  "--stake-verification-key-file", f"{stake}.vkey").strip()
        self.stake_keys = [self.stake_key, *(self.cli(
            "conway", "stake-address", "key-hash", "--stake-verification-key-file",
            self.run / f"testnet/pools-keys/pool{i}/staking-reward.vkey").strip()
            for i in range(1, self.args.producers + 1))]
        self.script = self.folder / "accepts.plutus"
        self.script.write_text(json.dumps(
            {"type": "PlutusScriptV2", "description": "", "cborHex": SCRIPT}))
        self.policy = self.cli("hash", "script", "--script-file", self.script).strip()

    def certificates(self):
        """CLI arguments that register the run's stake credential and delegate it to the pool
        of producer 1."""
        pools = {name: pool for pool, name in self.pools.items()}
        vkey = self.folder / "wallet-stake.vkey"
        registration = self.certificate(
            self.folder / "registration.cert", "stake-address", "registration-certificate",
            "--stake-verification-key-file", vkey, "--key-reg-deposit-amt",
            self.genesis_value("shelley", "keyDeposit"))
        delegation = self.certificate(
            self.folder / "delegation.cert", "stake-address", "stake-delegation-certificate",
            "--stake-verification-key-file", vkey, "--stake-pool-id", pools["producer1"])
        return ["--certificate-file", registration, "--certificate-file", delegation,
                "--witness-override", "2"]

    def minting(self, collateral):
        """The CLI arguments that mint one token, and the value of that token."""
        token = f"1 {self.policy}.{TOKEN}"
        return ["--tx-in-collateral", collateral, "--mint", token, "--mint-script-file",
                self.script, "--mint-redeemer-value", "1"], token

    def make_tx(self, label, spend, paid, change, keys, extra=(), witness=()):
        """A transaction that the stock CLI builds through the relay and through the control
        (`build` sets the fee and the execution units), signed with `keys`. An entry of `paid`
        is a --tx-out value, or a tuple of it and its datum or script flags; `witness` follows
        the input `spend`."""
        stem, net = self.folder / label, ["--testnet-magic", self.args.magic]
        outs = [arg for out in paid
                for arg in ("--tx-out", *((out,) if isinstance(out, str) else out))]
        argv = ["conway", "transaction", "build", "--tx-in", spend, *witness, *outs,
                "--change-address", change, *extra, *net]
        bodies = {}
        for name in RELAYS:
            self.cli(*argv, "--socket-path", self.socket(name), "--out-file",
                     f"{stem}-{name}.body")
            bodies[name] = json.loads(Path(f"{stem}-{name}.body").read_bytes())["cborHex"]
        self.check(f"{label}: the stock CLI builds the same body through the relay and the control",
                   bodies["relay"] == bodies["control"])
        signed = Path(f"{stem}.signed")
        self.cli("conway", "transaction", "sign", "--tx-body-file", f"{stem}-control.body",
                 *[a for key in keys for a in ("--signing-key-file", key)], *net,
                 "--out-file", signed)
        txid = self.cli("conway", "transaction", "txid", "--tx-file", signed,
                        "--output-text").strip()
        txid = json.loads(txid)["txhash"] if txid.startswith("{") else txid
        view = json.loads(self.cli("debug", "transaction", "view", "--tx-file", signed))
        units = [r["redeemer"]["execution units"] for r in view.get("redeemers") or []]
        cbor = json.loads(signed.read_bytes())["cborHex"]
        self.made += [f"{txid}#{index}" for index in range(len(paid) + 1)]
        self.results.setdefault("transactions", {})[label] = {
            "id": txid, "spends": spend, "bytes": len(cbor) // 2, "cli_execution_units": units}
        return {"id": txid, "cbor": cbor, "units": units}

    def evaluate(self, label, tx):
        """evaluateTransaction on both; the control must give the CLI's execution units."""
        found, traces = {}, {}
        for name in RELAYS:
            endpoint = self.endpoints[name]
            mark = endpoint.proxy.mark()
            with endpoint.session() as session:
                found[name] = answer(session, "evaluateTransaction",
                                     {"transaction": {"cbor": tx["cbor"]}})
            time.sleep(0.05)  # the proxy threads record the last messages
            traces[name] = check.render(endpoint.proxy.since(mark))
        self.results["transactions"][label].update(evaluation=found["relay"],
                                                   evaluation_n2c=traces["relay"])
        units = [{"memory": u["memory"], "cpu": u["steps"]} for u in tx["units"]]
        self.check(f"{label}: the relay's Ogmios evaluates as the control's",
                   found["relay"] == found["control"], found)
        self.check(f"{label}: the evaluation has the execution units of the stock CLI",
                   isinstance(found["control"], list)
                   and [entry.get("budget") for entry in found["control"]] == units, found)

    def send(self, label, tx, mempool):
        """submitTransaction through the relay's Ogmios, seen by the held mempool client."""
        endpoint = self.endpoints["relay"]
        empty = mempool.count()
        mark = endpoint.proxy.mark()
        reply = endpoint.call("submitTransaction", {"transaction": {"cbor": tx["cbor"]}})
        time.sleep(0.1)  # the proxy threads record the last messages
        trace = check.render(endpoint.proxy.since(mark))
        self.require(f"{label}: the relay's Ogmios submits the transaction and gets its id",
                     reply.get("result") == {"transaction": {"id": tx["id"]}}, reply)
        self.check(f"{label}: Ogmios sent it over LocalTxSubmission and the node accepted it",
                   "submit tx Conway" in trace and "submit accepted" in trace, trace)
        mempool.call("acquireMempool")  # waits until the snapshot changes
        seen = {"has": mempool.call("hasTransaction", {"id": tx["id"]}),
                "next": mempool.call("nextTransaction", {}),
                "size": mempool.call("sizeOfMempool")}
        self.check(f"{label}: the held mempool client sees the transaction", empty == 0
                   and seen["has"] is True
                   and seen["next"] == {"transaction": {"id": tx["id"]}}
                   and seen["size"]["transactions"]["count"] == 1, {"before": empty, **seen})
        self.results["transactions"][label].update(submit=reply["result"], n2c=trace,
                                                   mempool=seen["size"])

    def submit_again(self, label, tx, name):
        """Submit `tx` again through the Ogmios `name` if its node does not hold it: a slot
        battle can orphan the block with it, and a stock node does not take it back."""
        if time.monotonic() - self.submitted_again_at < 1:
            return
        self.submitted_again_at = time.monotonic()
        client = Mempool(self.endpoints[name])
        try:
            client.call("acquireMempool")
            if client.call("hasTransaction", {"id": tx["id"]}):
                return
        finally:
            client.close()
        reply = self.endpoints[name].call("submitTransaction",
                                          {"transaction": {"cbor": tx["cbor"]}})
        self.log(f"submitted {label} again through {name}")
        self.results.setdefault("submitted_again", []).append(
            {"transaction": label, "through": name, **reply.get("result", reply)})

    def await_inclusion(self, label, tx, mempool, limit, since):
        """Both followers get the transaction in a block with a block on it. `since` is the
        number of answers that the relay's follower had before the transaction was pending."""
        def found(name):
            blocks = self.followers[name].blocks() or []
            return next((b for b in blocks[:-1] if tx["id"] in tx_ids(b)), None)

        def orphaned():
            follower = self.followers["relay"]
            return (any(tx["id"] in tx_ids(e.get("block", {}))
                        for e in follower.snapshot()[since:])
                    and not any(tx["id"] in tx_ids(b) for b in follower.blocks() or ()))

        def both():
            seen = found("relay"), found("control")
            if all(seen):
                return seen
            if orphaned():
                self.submit_again(label, tx, "relay")
        began = time.monotonic()
        seen = self.wait(both, limit)
        self.require(f"{label}: both followers get a block with the transaction", seen,
                     {name: (self.followers[name].position(), self.followers[name].ended)
                      for name in RELAYS})
        relay, control = seen
        spends = next(t for t in control["transactions"] if t["id"] == tx["id"]).get("spends")
        self.check(f"{label}: both followers get the same block, with the transaction valid",
                   relay == control and spends == "inputs",
                   {"spends": spends, "difference": check.difference(control, relay)})
        def left():
            mempool.call("acquireMempool")
            return mempool.call("hasTransaction", {"id": tx["id"]}) is False
        self.check(f"{label}: the held mempool client sees it leave", self.wait(left, 30))
        self.results["transactions"][label]["block"] = {
            **point(control), "height": control["height"],
            "seen_after_s": round(time.monotonic() - began, 2)}

    def transact(self, label, make, limit=90):
        """Build and evaluate at one quiet tip and submit; then let the producers forge and
        find the transaction in both clients' chains."""
        mempool = Mempool(self.endpoints["relay"])
        try:
            with self.quiet():
                tx = make()
                self.evaluate(label, tx)
                since = len(self.followers["relay"].snapshot())
                self.send(label, tx, mempool)
            self.await_inclusion(label, tx, mempool, limit, since)
        finally:
            mempool.close()
        return tx

    def genesis_input(self):
        """The largest output at the genesis address, as the control's CLI lists it."""
        funds = json.loads(self.cli(
            "conway", "query", "utxo", "--address", self.genesis_address, "--output-json",
            "--testnet-magic", self.args.magic, "--socket-path", self.socket("control")))
        return max(funds, key=lambda ref: funds[ref]["value"]["lovelace"])

    def payment(self):
        def make():
            source = self.genesis_input()
            wallet = self.addresses["wallet"]
            return self.make_tx("payment", source,
                                [f"{wallet}+{500 * ADA}", f"{wallet}+{10 * ADA}"],
                                self.genesis_address, [self.genesis_key, self.stake_signer],
                                self.certificates())
        self.paid = self.transact("payment", make)["id"]
        self.expected = {"wallet": {f"{self.paid}#0", f"{self.paid}#1"}}

    def script_mint(self):
        wallet, receiver = self.addresses["wallet"], self.addresses["receiver"]
        arguments, token = self.minting(f"{self.paid}#1")
        tx = self.transact("mint", lambda: self.make_tx(
            "mint", f"{self.paid}#0",
            [f"{receiver}+{25 * ADA}", f"{wallet}+{10 * ADA}+{token}"], wallet,
            [self.wallet_key], arguments))
        self.check("mint: the transaction runs one Plutus script", len(tx["units"]) == 1,
                   tx["units"])
        self.minted = tx["id"]
        self.expected = {"wallet": {f"{self.paid}#1", f"{tx['id']}#1", f"{tx['id']}#2"},
                         "receiver": {f"{tx['id']}#0"}}
        with self.quiet() as tip:
            found = self.checkpoint("after two transactions", tip)
        delegations = {name: summary(found[name]["rewardAccountSummaries"], self.stake_key)
                       for name in RELAYS}
        self.results["stake_delegation"] = delegations["relay"]
        self.check("after two transactions: both Ogmios show the delegation that the payment "
                   "made", delegations["relay"] == delegations["control"] is not None,
                   delegations)

    # A spend through a reference script (--reference-spend)

    def unspent(self, refs):
        """{node: {"txid#index": row}} of the outputs of `refs` that the Ogmios of the node
        under test and of the control list."""
        found = {}
        for name in RELAYS:
            reply = self.endpoints[name].call(
                "queryLedgerState/utxo",
                {"outputReferences": [output_reference(ref) for ref in refs]})
            if "result" not in reply:
                raise cluster.Failure(f"{name}: no UTxO: {reply.get('error')}")
            found[name] = {f"{row['transaction']['id']}#{row['index']}": row
                           for row in reply["result"]}
        return found

    def reference_spend(self):
        """Lock an output at the script with an inline datum, put the script into an output of
        its own, and spend the locked output with that output as a reference input."""
        wallet, receiver, holder = (self.addresses[n] for n in ("wallet", "receiver", "other"))
        locker = self.cli("conway", "address", "build", "--payment-script-file", self.script,
                          "--testnet-magic", self.args.magic).strip()
        self.addresses["script"] = locker
        lock = self.transact("lock", lambda: self.make_tx(
            "lock", self.genesis_input(),
            [(f"{locker}+{20 * ADA}", "--tx-out-inline-datum-value", "42"),
             (f"{holder}+{10 * ADA}", "--tx-out-reference-script-file", self.script),
             f"{wallet}+{10 * ADA}"], self.genesis_address, [self.genesis_key]))
        locked, script_output, collateral = (f"{lock['id']}#{i}" for i in range(3))
        held, before = [locked, script_output, collateral], {}

        def spend():
            before.update(self.unspent(held))  # at the tip at which the CLI builds
            return self.make_tx(
                "reference spend", locked, [f"{receiver}+{5 * ADA}"], wallet, [self.wallet_key],
                ["--tx-in-collateral", collateral],
                ["--spending-tx-in-reference", script_output, "--spending-plutus-script-v2",
                 "--spending-reference-tx-in-inline-datum-present",
                 "--spending-reference-tx-in-redeemer-value", "1"])
        tx = self.transact("reference spend", spend)
        self.check("reference spend: the transaction runs one Plutus script",
                   len(tx["units"]) == 1, tx["units"])
        row = before["control"].get(script_output, {})
        self.check("reference spend: before it, both Ogmios hold the locked output with its "
                   "datum and the script in its output", before["relay"] == before["control"]
                   and set(before["control"]) == set(held)
                   and before["control"][locked].get("datum") == "182a"  # CBOR 42
                   and row.get("script", {}).get("language") == "plutus:v2"
                   and row["script"].get("cbor") == SCRIPT[2:], before)
        placed = {name: next(t for block in self.followers[name].blocks() or ()
                             for t in block["transactions"] if t["id"] == tx["id"])
                  for name in RELAYS}
        self.check("reference spend: both followers give it with the locked output as its "
                   "input, the script output as a reference input and no script of its own",
                   all(t["inputs"] == [output_reference(locked)]
                       and t.get("references") == [output_reference(script_output)]
                       and not t.get("scripts") for t in placed.values()),
                   {name: {key: t.get(key) for key in ("inputs", "references", "scripts")}
                    for name, t in placed.items()})
        made = [f"{tx['id']}#0", f"{tx['id']}#1"]
        self.expected = {"script": set(), "other": {script_output},
                         "receiver": {made[0]}, "wallet": {collateral, made[1]}}
        with self.quiet() as tip:
            self.checkpoint("after the reference spend", tip)
            after = self.unspent([*held, *made])
        self.check("reference spend: after it, both Ogmios hold its new outputs, the script "
                   "output and the collateral unchanged, and not the locked output",
                   after["relay"] == after["control"]
                   and set(after["control"]) == {script_output, collateral, *made}
                   and all(after["control"][ref] == before["control"][ref]
                           for ref in (script_output, collateral)), after)
        self.results["reference_spend"] = {
            "locked": locked, "reference_input": script_output, "collateral": collateral,
            "before": before["control"], "after": after["control"]}

    # The partition

    def rollback(self):
        wallet, receiver, other = (self.addresses[n] for n in ("wallet", "receiver", "other"))
        change = f"{self.minted}#2"
        mempool = Mempool(self.endpoints["relay"])
        try:
            with self.quiet() as fork:
                near = self.make_tx("near", change, [f"{other}+{7 * ADA}"], wallet,
                                    [self.wallet_key])
                far = self.make_tx("far", change, [f"{other}+{9 * ADA}"], wallet,
                                   [self.wallet_key])
                # Nothing on the other side spends its input: does a node take it back?
                unopposed = self.make_tx(
                    "unopposed", f"{self.minted}#0", [f"{other}+{3 * ADA}"], receiver,
                    [self.folder / "receiver.skey"])
                self.evaluate("near", near)
                for name in self.far:
                    for link in self.links[name]:
                        link.rule = forkproof.partitioned
                self.log(f"cut {', '.join(self.far)} off the relays")
                self.send("near", near, mempool)
                for name, tx in (("relay", unopposed), ("control", unopposed), ("other", far)):
                    reply = self.endpoints[name].call(
                        "submitTransaction", {"transaction": {"cbor": tx["cbor"]}})
                    self.require(f"partition: the {name} Ogmios submits its transaction",
                                 reply.get("result") == {"transaction": {"id": tx["id"]}}, reply)
                marks = {name: (len(self.followers[name].snapshot()),
                                len(self.observers[name].rollbacks)) for name in RELAYS}
            self.take_shape((near, unopposed), far, fork)
            near_block = next(b for b in self.followers["control"].blocks()
                              if near["id"] in tx_ids(b))
            near_point, fork_point = point(near_block), point(fork)
            asked = self.questions(network=False)
            abandoned = {name: self.hold(name, near_point, asked) for name in RELAYS}
            self.same("rollback: the relay's Ogmios answers the branch to be abandoned as the "
                      "control's", abandoned["relay"].before, abandoned["control"].before)
            listed = outputs(abandoned["control"].before["utxo by output reference"])
            self.check("rollback: before it, the clients see the output of the branch",
                       f"{near['id']}#0" in listed and f"{far['id']}#0" not in listed,
                       sorted(listed))
            # No producer forges from here until the mempools are read: nothing can put a
            # returned transaction into a block yet.
            self._forge(False)
            self.heal_partition(far, fork_point, marks)
            self.expected = {"wallet": {f"{self.paid}#1", f"{self.minted}#1", f"{far['id']}#1"},
                             "receiver": {f"{self.minted}#0"}, "other": {f"{far['id']}#0"}}
            with self.quiet() as tip:
                returned = self.check_returned(unopposed)
                self.checkpoint("after the rollback", tip)
                self.check_abandoned(abandoned, near_point, fork_point, tip)
                self.check_first_state("after the rollback")
            if returned:
                self.follow_returned(unopposed)
        finally:
            mempool.close()

    def check_returned(self, unopposed):
        """Only serve mode reconsiders transactions of abandoned blocks."""
        found = {}
        for name in RELAYS:
            client = Mempool(self.endpoints[name])
            found[name] = {"pending": client.count(), "has": client.call(
                "hasTransaction", {"id": unopposed["id"]})}
            client.close()
        self.results["rollback"]["mempools_after"] = found
        restore = self.args.mode == "serve"
        self.check(f"rollback: the {self.args.mode} mempool follows its rollback policy",
                   found["relay"] == {"pending": int(restore), "has": restore}, found)
        return found["relay"]["has"]

    def follow_returned(self, unopposed):
        """The node under test took the transaction back: both followers get it in a block."""
        mempool = Mempool(self.endpoints["relay"])
        try:
            since = len(self.followers["relay"].snapshot())
            mempool.call("acquireMempool")
            self.await_inclusion("unopposed", unopposed, mempool, 90, since)
        finally:
            mempool.close()
        self.returned = True
        self.expected["receiver"] = {f"{unopposed['id']}#1"}
        self.expected["other"].add(f"{unopposed['id']}#0")

    def take_shape(self, near, far, fork):
        """Wait for a short branch with the `near` transactions on the relays' side and a longer
        one with `far` under its tip."""
        deadline = time.monotonic() + 45  # a node forecasts 3k/f = 60 slots
        while True:
            self.check_alive()
            ours, theirs = self.chain("control"), self.chain(self.far[0])
            common = cluster.common_prefix(ours, theirs)
            mine, other = ours[common:], theirs[common:]
            if (all(any(tx["id"] in b["txs"] for b in mine) for tx in near)
                    and any(far["id"] in b["txs"] for b in other[:-1])
                    and len(other) >= len(mine) + 2
                    and all(any(tx["id"] in tx_ids(b) for b in f.blocks() or ())
                            for f in self.followers.values() for tx in near)):
                break
            if len(mine) > self.args.k - 2 or time.monotonic() > deadline:
                raise forkproof.Inconclusive(
                    f"the branches have {len(mine)} and {len(other)} blocks, not a short one "
                    "and a longer one with their transactions")
            if not any(far["id"] in b["txs"] for b in other):
                self.submit_again("far", far, "other")
            time.sleep(0.05)
        self.check("rollback: the branches fork at the tip that stood when the cut was made",
                   common and ours[common - 1]["hash"] == fork["hash"], common)
        self.results["rollback"] = {"fork_point": point(fork), "branch_blocks": [len(mine),
                                                                               len(other)]}

    def heal_partition(self, far, fork_point, marks):
        self.require("rollback: the node under test and the control are on one branch before "
                     "the heal", self.settle(RELAYS, quiet=0.5, limit=10)
                     and self.agreed(RELAYS, limit=10), {name: self.tip(name) for name in RELAYS})
        for name in self.far:
            for link in self.links[name]:
                link.deliver()
        self.log("healed")

        def switched():
            return all(any(far["id"] in b["txs"] for b in self.chain(name)) and any(
                far["id"] in tx_ids(b) for b in self.followers[name].blocks() or ())
                for name in RELAYS)
        began = time.monotonic()
        self.require("rollback: both nodes and followers switch to the longer branch",
                     self.wait(switched, 30), {name: self.tip(name) for name in RELAYS})
        backs = {name: [e["point"] for e in self.followers[name].snapshot()[marks[name][0]:]
                        if e["direction"] == "backward"] for name in RELAYS}
        self.check("rollback: both held followers roll back to the fork point",
                   backs["relay"][:1] == backs["control"][:1] == [fork_point], backs)
        depths = {name: self.observers[name].rollbacks[marks[name][1]:][:1] for name in RELAYS}
        self.check("rollback: the node under test and the control abandon as many blocks",
                   depths["relay"] == depths["control"] != [], depths)
        self.results["rollback"].update(
            followers_rolled_back_to=backs["relay"], abandoned_blocks=depths["control"],
            switched_after_s=round(time.monotonic() - began, 2))

    def check_abandoned(self, abandoned, near_point, fork_point, tip):
        found = {}
        for name in RELAYS:
            found[name] = abandoned[name].answers()
            self.same(f"rollback: the {name} Ogmios answers the abandoned state as before",
                      found[name], abandoned[name].before)
        self.same("rollback: the relay's Ogmios answers the abandoned state as the control's",
                  found["relay"], found["control"])
        # A client that stopped on the abandoned branch comes back with its checkpoints.
        late = {name: Follower(self.endpoints[name], [near_point, fork_point])
                for name in RELAYS}
        try:
            self.require("late client: it intersects at the fork point, not on the abandoned "
                         "branch", all(f.intersection == fork_point for f in late.values()),
                         {name: f.intersection for name, f in late.items()})
            self.require("late client: it reaches the tip", self.wait(
                lambda: all(f.position() == tip["hash"] for f in late.values()), 30),
                {name: f.position() for name, f in late.items()})
            self.check_followers("late client", late)
        finally:
            for follower in late.values():
                follower.stop()
        errors = {name: self.endpoints[name].call("acquireLedgerState", {"point": near_point})
                  .get("error") for name in RELAYS}
        self.check("late client: both refuse to acquire the abandoned point, with one error",
                   errors["relay"] == errors["control"] is not None, errors)
        self.results["rollback"]["abandoned_point_error"] = errors["relay"]

    # Restarts

    def checkpoints(self):
        """What a client saves to resume: the newest blocks that the control follower has, its
        intersection and the points saved before, newest first."""
        follower = self.followers["control"]
        newest = [point(block) for block in reversed((follower.blocks() or [])[-6:])]
        points = []
        for found in (*newest, follower.intersection, *self.saved):
            if found != "origin" and found not in points:
                points.append(found)
        self.saved = points[:12]
        return self.saved

    def client_restart(self):
        points = self.checkpoints()
        self.disconnect()
        height = len(self.chain("control"))
        self.require("client restart: the chain advances while no client is connected",
                     self.wait(lambda: len(self.chain("control")) >= height + 3, 60))
        self.connect(1)
        with self.quiet() as tip:
            self.new_followers("after the client restart", points)
            self.checkpoint("after the client restart", tip)

    def server_restart(self):
        """SIGKILL of the node under test and of the control, with their clients connected."""
        with self.quiet() as tip:
            read_at, height = point(tip), len(self.chain("control"))
            held = {name: self.hold(name, read_at, self.questions(network=False))
                    for name in RELAYS}
            self.require("server restart: the followers reach the tip before it", self.wait(
                lambda: all(f.position() == tip["hash"] for f in self.followers.values()), 30))
        points = self.checkpoints()
        nodes = {name: self.nodes.pop(name) for name in RELAYS}
        for node in nodes.values():
            node.process.kill()
        for node in nodes.values():
            node.process.wait()
        killed = time.monotonic()
        self.wait(lambda: all(f.ended for f in self.followers.values()), 30)
        ends = {name: self.followers[name].ended for name in RELAYS}
        self.check("server restart: Ogmios ends both held followers alike",
                   ends["relay"] is not None and ends["relay"] == ends["control"], ends)
        views = {name: ending(held[name].session) for name in RELAYS}
        self.check("server restart: a held ledger state ends alike on both",
                   views["relay"] == views["control"] and not views["control"].startswith(
                       "answered"), views)
        self.check("server restart: both Ogmios report that their node is gone", self.wait(
            lambda: not any(self.endpoints[name].connected() for name in RELAYS), 30),
            {name: self.endpoints[name].health() for name in RELAYS})
        producer = self.far[0]
        forged = len(self.chain(producer))
        self.require("server restart: the chain advances while the nodes are down",
                     self.wait(lambda: len(self.chain(producer)) >= forged + 2, 30))
        for name, node in nodes.items():
            node.log.rename(node.folder / "node-before-restart.log")
            node.start()
            self.nodes[name] = node
        for name, port in (("relay", cluster.RELAY_PORT), ("control", forkproof.CONTROL_PORT)):
            self.listening(name, port)
        self.require("server restart: both Ogmios reconnect to the restarted nodes by "
                     "themselves", self.wait(
                         lambda: all(self.endpoints[name].connected() for name in RELAYS), 120),
                     {name: self.endpoints[name].health() for name in RELAYS})
        self.results["server_restart"] = {
            "followers_ended": ends, "held_state_ended": views,
            "reconnected_after_s": round(time.monotonic() - killed, 2)}
        nodes_up = [*self.producers, *RELAYS]
        self.require("server restart: the nodes are in step again", self.wait(
            lambda: len({self.tip(name) for name in nodes_up}) == 1, 150),
            {name: self.tip(name) for name in nodes_up})
        with self.quiet() as tip:
            self.new_followers("after the server restart", points)
            self.checkpoint("after the server restart", tip)
            self.read_again(read_at, held, len(self.chain("control")) - height)
        wallet, receiver = self.addresses["wallet"], self.addresses["receiver"]
        source = f"{self.results['transactions']['far']['id']}#1"
        arguments, token = self.minting(f"{self.paid}#1")
        tx = self.transact("mint after the restart", lambda: self.make_tx(
            "mint after the restart", source, [f"{receiver}+{10 * ADA}+{token}"], wallet,
            [self.wallet_key], arguments), limit=150)
        self.check("mint after the restart: the transaction runs one Plutus script",
                   len(tx["units"]) == 1, tx["units"])
        self.expected["wallet"] -= {source}
        self.expected["wallet"].add(f"{tx['id']}#1")
        self.expected["receiver"].add(f"{tx['id']}#0")
        with self.quiet() as tip:
            self.checkpoint("after a mint on the restarted node", tip)

    def read_again(self, at, held, blocks_since):
        """New sessions acquire the point that was held when the nodes were killed."""
        found, acquired = {}, {}
        for name in RELAYS:
            with self.endpoints[name].session() as session:
                reply = session.call("acquireLedgerState", {"point": at})
                acquired[name] = "error" not in reply
                found[name] = {"refused": reply["error"]} if not acquired[name] else {
                    key: answer(session, method, params)
                    for key, method, params in held[name].asked}
        self.same("server restart: a new session reads the point held before it as the "
                  "control's does", found["relay"], found["control"])
        if acquired["control"]:
            self.same("server restart: the control answers that point as before the restart",
                      found["control"], held["control"].before)
        self.results["server_restart"]["point_held_before"] = {
            "acquired_again": acquired, "blocks_since": blocks_since}

    def full_chain(self):
        with self.quiet() as tip:
            full = {name: Follower(self.endpoints[name], ["origin"]) for name in RELAYS}
            try:
                self.require("from origin: both followers reach the tip", self.wait(
                    lambda: all(f.position() == tip["hash"] for f in full.values()), 120),
                    {name: f.position() for name, f in full.items()})
                self.check_followers("from origin", full)
                blocks = full["control"].blocks()
                held = [t for block in blocks for t in tx_ids(block)]
                made = {label: entry["id"] for label, entry in
                        self.results["transactions"].items()}
                abandoned = {"near"} if self.returned else {"near", "unopposed"}
                self.check("from origin: the chain holds every transaction once, without the "
                           "abandoned ones", all(held.count(txid) == (label not in abandoned)
                                                for label, txid in made.items()),
                           {label: held.count(txid) for label, txid in made.items()})
                self.results["chain_from_origin"] = {"blocks": len(blocks),
                                                     "transactions": len(held)}
            finally:
                for follower in full.values():
                    follower.stop()

    def close(self):
        self.disconnect()
        super().close()

    def keep(self, target, report):
        super().keep(target, report)
        for path in self.run.glob("ogmios-*.log"):
            shutil.copyfile(path, target / path.name)
        for path in self.run.glob("*/node-before-restart.log"):
            shutil.copyfile(path, target / f"{path.parent.name}-before-restart.log")


class Observer23(peers.Observer):
    """peers.Observer proposes node-to-client 16 to 19; node 11.2.4 offers 23 only."""

    def send(self, protocol, message):
        if protocol == 0:  # the handshake proposal
            message = [0, {0x8000 + 23: [self.magic, False]}]
        super().send(protocol, message)


class Flow11(Flow):
    """Flow on cardano-node 11.2.4, for Ogmios 6.15.0."""

    node_release = genesis11.NODE_RELEASE
    not_covered = ["protocol version 11: the chain stays at 10",
                   "DRep registrations and governance actions: the new queries answer for none",
                   *NOT_COVERED]

    @staticmethod
    def stock_inputs(run):
        stock, release, _ = genesis11.pinned_inputs()
        apex = cluster.pinned_inputs()[2]  # for the Shelley protocol parameters
        # make_genesis() reads these after create-testnet-data has written them.
        written = {era: run / f"testnet/{era}-genesis.json" for era in ("alonzo", "conway")}
        return stock, release, {**apex, **written}

    def manifest(self):
        document = super().manifest()
        document["profiles"][0]["reference"]["node"] = self.node_release
        return document

    def observe(self):
        for name in self.nodes:
            self.observers[name] = Observer23(name, str(self.socket(name)), self.args.magic)
            self.observers[name].start()

    def connect(self, generation):
        super().connect(generation)
        accepted = sorted({event for endpoint in self.endpoints.values()
                           for connection in endpoint.proxy.connections
                           for event in connection.summary()
                           if event.startswith("handshake accept")})
        self.check(f"start {generation + 1}: every Ogmios speaks node-to-client 23 to its node",
                   accepted == ["handshake accept 23"], accepted)

    def questions(self, network=True):
        asked = [q for q in super().questions(network)
                 if q[1] not in ogmios.REMOVED[self.args.ogmios]]
        return asked + [(method, method, {"to": str(self.run / "dump.cbor")}
                         if method == DUMP else None)
                        for method in ogmios.ADDED[self.args.ogmios]]

    def checkpoint(self, label, tip):
        found = super().checkpoint(label, tip)
        self.results["checkpoints"][label]["dump_bytes"] = found["control"][DUMP].get("bytes")
        return found


FLOWS = {"6.8.0": Flow, "6.10.0": Flow, "6.15.0": Flow11}  # 6.15.0 needs node 11


def cache():
    return Path(os.environ.get("MARROW_CACHE") or Path.home() / ".cache/marrow/m0").resolve()


def inside(args, run):
    """Runs in the private namespaces."""
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.mount(b"tmpfs", os.fsencode(run), b"tmpfs", 0, b"mode=700,size=4g"):
        raise cluster.Failure(f"cannot mount a tmpfs: {os.strerror(ctypes.get_errno())}")
    libc.prctl(47, 4, 0, 0, 0)  # PR_CAP_AMBIENT_CLEAR_ALL: the nodes get no capabilities
    os.umask(0o077)
    network = argparse.Namespace(
        name="clients-flow", producers=3, relay=args.relay, marrow=args.marrow,
        scenario="clients-flow", k=args.k, f=args.f, epoch=args.epoch,
        conway_epoch=0, magic=args.magic, delay=args.delay, order="minority", depth="k",
        keep=args.keep, tx=False, ogmios=args.ogmios, reference_spend=args.reference_spend,
        mode=args.mode)
    executable = ogmios.binary(cache(), args.ogmios, False)
    kind = FLOWS[args.ogmios]
    flow = kind(network, run, *kind.stock_inputs(run), executable)
    header = {
        "relay": args.relay, "mode": args.mode, "ogmios": args.ogmios,
        "reference_spend": args.reference_spend,
        "ogmios_release_sha256": ogmios.RELEASES[args.ogmios][1],
        "ogmios_sha256": reference.sha256(executable),
        "node": f"cardano-node {kind.node_release}", "protocol_version": "10.0",
        "k": args.k, "f": args.f, "epoch_slots": args.epoch, "magic": args.magic,
        "isolation": forkproof.isolation()}
    report, status = {}, 125
    try:
        flow.execute()
        status = 0 if all(flow.checks.values()) else 1
    except forkproof.Inconclusive as error:
        status = 2
        report["inconclusive"] = str(error)
    except forkproof.Stopped:
        status = 1
    except cluster.NodeExit as error:
        flow.log(str(error))
        flow.log_tails()
        if error.name == "relay":
            flow.checks["the node under test stays up"], status = False, 1
        report["error"] = str(error)
    except cluster.Stop as stop:
        status = 128 + stop.signum
    except Exception as error:  # a harness failure still reports what it saw
        flow.log(f"failed: {traceback.format_exc()}")
        flow.log_tails()
        report["error"] = f"{type(error).__name__}: {error}"
    finally:
        for signum in cluster.SIGNALS:
            signal.signal(signum, signal.SIG_IGN)
        flow.close()
    unread = [e for e in flow.proxy_errors if "decode" in e]
    if unread:
        flow.checks["the proxies read every node-to-client message"] = False
        status = status or 1
    if args.relay == "marrow" and flow.marrow_bin:
        report["marrow_warnings"] = flow.marrow_warnings()
    report = {"harness": header, **flow.results, "checks": flow.checks, **report,
              "not_covered": flow.not_covered, "pass": status == 0}
    if args.keep and flow.config.is_dir():
        flow.keep(args.keep.resolve(), report)
    print(json.dumps(report, indent=1, default=str), flush=True)
    return status


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--relay", choices=("marrow", "stock"), default="marrow")
    parser.add_argument("--mode", choices=("run", "serve"), default="run")
    parser.add_argument("--marrow", type=Path, help="marrow binary or release prefix")
    parser.add_argument("--ogmios", choices=tuple(FLOWS), default="6.8.0")
    parser.add_argument("--reference-spend", action="store_true",
                        help="only a Plutus V2 spend with an inline datum through a reference "
                        "script, in place of the mint, partition and restarts")
    parser.add_argument("--k", type=int, default=10, help="security parameter")
    parser.add_argument("--f", type=float, default=0.5, help="active slots coefficient")
    parser.add_argument("--epoch", type=int, default=200, help="epoch length in slots")
    parser.add_argument("--magic", type=int, default=4242)
    parser.add_argument("--delay", type=float, default=0.02, help="one-way delay of each link")
    parser.add_argument("--keep", type=Path, help="copy configurations, logs and the report "
                        "to DIR (never keys or transaction files)")
    args = parser.parse_args(argv)
    if args.relay == "marrow" and not args.marrow:
        parser.error("--relay marrow needs --marrow")
    if args.relay == "stock" and args.mode != "run":
        parser.error("--relay stock needs --mode run")
    if args.magic in cluster.PUBLIC_MAGICS:
        parser.error("use a private network magic")
    args.marrow = args.marrow and args.marrow.resolve()
    return args


def main(argv):
    args = parse_args(argv)
    if cluster.MOUNT_MARK in os.environ:
        return inside(args, Path(os.environ.pop(cluster.MOUNT_MARK)))
    FLOWS[args.ogmios].stock_inputs(Path())  # fetches them once, while there is a network
    ogmios.binary(cache(), args.ogmios, False)
    mount = tempfile.mkdtemp(prefix="marrow-clientsflow.")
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
