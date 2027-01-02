#!/usr/bin/env python3
"""M5 transaction round trips through the relay in the closed lab of tools/cluster.

    run.py --marrow PREFIX [--node 10.5.3|10.1.4] [--mode run|serve] [--keep DIR]
    run.py --relay stock [--node 10.5.3|10.1.4] [--keep DIR]   a stock relay: it checks the run

One run makes the private network of tools/cluster (two stock producers, the relay under
test, a stock reader behind it and a stock reference node) with the stock release of --node:
10.5.3 starts in Conway with the parameters of Vector testnet, 10.1.4 stays in Babbage
(protocol version 7) with those of Prime testnet. --mode serve starts Marrow with its Dingo
launch (`marrow serve`) and the same node configuration. The run submits disposable
transactions that it builds with the stock cardano-cli from the genesis funds, among them
Plutus mints over and under their execution budget. Keys exist only in the run's private
tmpfs.

The reference node is the control: it never sends a transaction to another node (its
producers' TxSubmission2 requests are held), so what it answers is what the stock mempool
answers for the same submissions. The producers' requests to the relay are held too, until
the checks of the full pool are done: until then nothing that the relay holds reaches a block.
The relay and the control both get a one-block pool. Taps record the TxSubmission2 messages
between the relay, the producers and the reader.

stdout: one JSON report, with the evidence of each check under "m5". Exit status: 0 all
checks pass, 1 a check fails, 125 the harness fails.
"""

import argparse
import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import NamedTuple

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "cluster"), str(HERE.parent / "clients")]

import cluster  # noqa: E402  the private stock network
import minicbor  # noqa: E402
import peers  # noqa: E402
import tap  # noqa: E402
import wallet  # noqa: E402
import wire  # noqa: E402

CONTROL = "reference"
ADA = 1_000_000
TAPS = {"relay": 4400, "reader": 4500, CONTROL: 4600}
EXPIRES_IN = 6  # slots
LARGE = 14_500  # bytes of metadata
CHAIN = 25  # more than the 10 unacknowledged ids of TxSubmission2
STALL = 10  # seconds without inclusion before the producers get a transaction again
ALWAYS_SUCCEEDS = "4e4d01000033222220051200120011"  # a PlutusV1 script, in its text envelope
SCRIPT_FEE = 5 * ADA  # above the fee for the most units that a transaction may declare
# `marrow serve`: no API that Dingo opens by default, and a pool of one stock block. The Dingo
# launch takes the capacity as exact bytes; cardano-node rounds its override up to blocks.
DINGO_SETTINGS = """\
storageMode: "core"
plugins:
  api:
    utxorpc:
      config:
        port: 0
  mempool:
    config:
      capacity: {capacity}
"""


class Target(NamedTuple):
    era: str        # the cardano-cli era command
    index: int      # its era index in the node protocols
    apex: str       # the pinned profile whose parameters and cost models the chain takes
    generator: str  # the release whose CLI writes the test data: 10.1 writes no Byron genesis
    protocol: int   # the major protocol version of the chain


TARGETS = {"10.5.3": Target("conway", wire.CONWAY, "vector-testnet", "10.5.3", 10),
           # Prime testnet: version 7, in its pinned genesis and in its state at epoch 80.
           "10.1.4": Target("babbage", wire.BABBAGE, "prime-testnet", "10.5.3", 7)}


def parents(tx):
    """The ids of the transactions whose outputs `tx` spends."""
    start, end = peers.elements(tx)[0]
    inputs = peers.decode(tx[start:end])[0][0]
    if isinstance(inputs, tuple):  # a set, tag 258
        inputs = inputs[2]
    return {spent[0].hex() for spent in inputs}


def retained_bytes(tx):
    """Dingo counts each produced output as well as the submitted CBOR.

    All transactions in the pressure phase are ordinary, valid payments.
    Use their actual output spans, not the length of a re-encoding.
    """
    body = minicbor.head(tx, 0)[2]
    fields = minicbor.items(tx, body)
    outputs = next(value for (key, _), (value, _) in zip(fields[::2], fields[1::2])
                   if minicbor.value(tx, key) == 1)
    return len(tx) + sum(end - start for start, end in minicbor.items(tx, outputs))


def readable(value):
    """A CBOR value as JSON: bytes shortened, tags named."""
    if isinstance(value, bytes):
        return value.hex()[:16] + ("..." if len(value) > 8 else "")
    if isinstance(value, tuple) and value[:1] == ("tag",):
        return {"tag": value[1], "value": readable(value[2])}
    if isinstance(value, (list, tuple)):
        return [readable(item) for item in value]
    if isinstance(value, dict):
        return {json.dumps(readable(key)): readable(item) for key, item in value.items()}
    return value


def described(answer):
    """What a node answered to a submission."""
    accepted, reason = answer
    if accepted:
        return {"accepted": True}
    return {"accepted": False, "bytes": len(reason), "sha256": hashlib.sha256(reason).hexdigest(),
            "reason": json.dumps(readable(peers.decode(reason)[0]))[:300]}


def tagged(value):
    return isinstance(value, tuple) and value[:1] == ("tag",)


def shape(value):
    """Compare all fields of a failure, including the bytes needed to replay it, except text."""
    if isinstance(value, str):
        return "text"
    if tagged(value):
        return ("tag", value[1], shape(value[2]))
    if isinstance(value, list):
        return [shape(item) for item in value]
    if isinstance(value, dict):
        return {key: shape(item) for key, item in value.items()}
    return value


def texts(value):
    """The text strings of a decoded CBOR value, in order."""
    if isinstance(value, str):
        return [value]
    if tagged(value):
        return texts(value[2])
    items = value.values() if isinstance(value, dict) else value if isinstance(value, list) else ()
    return [text for item in items for text in texts(item)]


class LocalView(peers.Observer):
    """The relay's chain with its transactions, from its node socket, and each change."""

    def __init__(self, *args):
        super().__init__(*args)
        self.changes = []  # (monotonic time, True: added, False: removed, block facts)

    def forward(self, content):
        super().forward(content)
        with self.lock:
            self.changes.append((time.monotonic(), True, self.chain[-1]))

    def backward(self, point):
        with self.lock:
            before = list(self.chain)
        super().backward(point)
        with self.lock:
            now = time.monotonic()
            self.changes += [(now, False, block) for block in before[len(self.chain):]]

    def held(self, moment):
        """The ids of the transactions on the chain at `moment`."""
        with self.lock:
            changes = list(self.changes)
        held = {}
        for at, added, block in changes:
            if at > moment:
                break
            for tx_id in block["txs"]:
                held[tx_id] = added
        return {tx_id for tx_id, there in held.items() if there}


class Exercise(cluster.Cluster):
    def __init__(self, *args):
        super().__init__(*args)
        self.target = TARGETS[self.release["node"]]
        self.verdicts, self.evidence = {}, {}
        self.taps, self.probes = {}, {}
        self.accepted, self.refused, self.dropped = {}, {}, {}  # id: Tx
        self.local = self.wallet = self.fan = self.snapshot = self.order = None
        self.snapshot_ids, self.resubmitted = [], []
        self.zero = 0.0

    def cli(self, *argv):
        # cardano-cli 10.1 has no `hash genesis-file`: a genesis hash is that of its bytes.
        if self.target.era == "babbage" and argv[:2] == ("hash", "genesis-file"):
            return peers.blake2b(Path(argv[3]).read_bytes()).hex()
        if argv[1:3] not in (("genesis", "create-testnet-data"), ("stake-pool", "id")):
            return super().cli(*argv)
        # Neither is in the 10.1 CLI as the harness calls it: the generator's CLI runs both.
        own, self.cli_bin = self.cli_bin, self.args.generator
        try:
            return super().cli(*argv)
        finally:
            self.cli_bin = own

    def make_genesis(self):
        super().make_genesis()
        path = self.genesis["shelley"][0]
        genesis = json.loads(path.read_bytes())
        version = genesis["protocolParams"]["protocolVersion"]
        if version["major"] != self.target.protocol:  # the cluster starts Babbage with 8
            version["major"] = self.target.protocol
            path.write_text(json.dumps(genesis))
            self.genesis["shelley"] = (path, self.cli("hash", "genesis-file",
                                                      "--genesis", path).strip())

    # --- the network ------------------------------------------------------------------------

    def write_node(self, name, ports, initiator_only=False):
        if name in TAPS:
            ports = [self.tapped(name, index, port) for index, port in enumerate(ports, 1)]
        config, topology = super().write_node(name, ports, initiator_only)
        if name in ("relay", CONTROL):
            settings = json.loads(config.read_bytes())
            settings["MempoolCapacityBytesOverride"] = 1  # rounded up to one block
            config.write_text(json.dumps(settings, indent=1) + "\n")
        return config, topology

    def hard_forks(self):
        forks = super().hard_forks()
        if self.target.era == "babbage":
            del forks["Conway"]  # as Prime testnet: no Conway by configuration
        return forks

    def run_argv(self, binary, name, port, config, topology):
        """A node's launch; in serve mode, Marrow's Dingo launch."""
        if binary != self.marrow_bin or self.args.mode != "serve":
            return super().run_argv(binary, name, port, config, topology)
        settings = self.config / "dingo.yaml"
        settings.write_text(DINGO_SETTINGS.format(capacity=self.block_bytes()))
        return [binary, "serve", "--config", settings, "--cardano-config", config,
                "--topology", topology, "--data-dir", self.run / name / "db",
                "--socket-path", self.socket(name), "--bind-addr", "127.0.0.1",
                "--port", str(port), "--peer-sharing=false"]

    def keep(self, target, report):
        super().keep(target, report)
        if (settings := self.config / "dingo.yaml").is_file():
            shutil.copyfile(settings, target / settings.name)

    def block_bytes(self):
        """The mempool bytes of one block: maxBlockBodySize less the block overhead."""
        genesis = json.loads(self.genesis["shelley"][0].read_bytes())
        return genesis["protocolParams"]["maxBlockBodySize"] - 1024

    def tapped(self, name, index, port):
        target = "relay" if port == cluster.RELAY_PORT else self.producers[index - 1]
        key = f"{name}>{target}"
        self.taps[key] = tap.Tap(TAPS[name] + index, port, key)
        # The control's pool never leaves it. The relay's transactions reach no producer until
        # full_pool releases these: the checks before need them pending, however long they take.
        if name in (CONTROL, "relay"):
            self.taps[key].hold("server")
        return TAPS[name] + index

    # --- what the phases use ----------------------------------------------------------------

    def note(self, message):
        cluster.log(f"txexercise at {time.monotonic() - self.zero:.1f} s: {message}")

    def since_start(self, moment=None):
        return round((time.monotonic() if moment is None else moment) - self.zero, 2)

    def until(self, what, ready, limit, pause=0.02):
        deadline = time.monotonic() + limit
        while True:
            self.check_alive()
            if value := ready():
                return value
            if time.monotonic() >= deadline:
                raise cluster.Failure(f"not within {limit} s: {what}")
            time.sleep(pause)

    def check(self, name, passed, **facts):
        self.verdicts[name] = bool(passed)
        self.evidence[name] = facts
        self.note(f"{'pass' if passed else 'FAIL'}: {name}")

    def monitor(self, name):
        return wire.Monitor(self.socket(name), self.args.magic, self.target.index)

    def submission(self, name):
        return wire.Submission(self.socket(name), self.args.magic, self.target.index)

    def probe(self, name):
        if name not in self.probes:
            self.probes[name] = self.monitor(name)
        return self.probes[name]

    def slot(self, name):
        probe = self.probe(name)
        slot = probe.acquire()
        probe.release()
        return slot

    def pool(self, name):
        """(slot, (capacity, bytes, count), ids in order) of one snapshot."""
        probe = self.probe(name)
        slot = probe.acquire()
        sizes = probe.sizes()
        ids = [wire.txid(tx) for tx in probe.walk()]
        probe.release()
        return slot, sizes, ids

    def measures(self, name):
        """MsgGetMeasures of one snapshot; None before node-to-client version 20."""
        probe = self.probe(name)
        if probe.version < 20:
            return None
        probe.acquire()
        found = probe.measures()
        probe.release()
        return found

    def has(self, name, ids):
        """(slot, whether the pool has each id) of one snapshot."""
        probe = self.probe(name)
        slot = probe.acquire()
        found = [probe.has(tx_id) for tx_id in ids]
        probe.release()
        return slot, found

    def send_tx(self, name, tx, limit=30):
        with self.submission(name) as session:
            session.submit(tx.cbor)
            answer = session.answer(limit)
        if answer is None:
            raise cluster.Failure(f"{name} did not answer {tx.label} within {limit} s")
        return answer

    def accept(self, tx, names=("relay", CONTROL)):
        for name in names:
            answer = self.send_tx(name, tx)
            if not answer[0]:
                raise cluster.Failure(f"{name} refused {tx.label} {tx.id}: {described(answer)}")
        self.accepted[tx.id] = tx

    def cli_submit(self, name, tx):
        """cardano-cli's own submission: (exit status, its output)."""
        result = subprocess.run(
            [self.cli_bin, self.target.era, "transaction", "submit", "--tx-file", tx.path,
             "--socket-path", self.socket(name), "--testnet-magic", str(self.args.magic)],
            capture_output=True, text=True, timeout=60)
        return result.returncode, " ".join((result.stdout + result.stderr).split())

    def cli_pool(self, name, *query):
        """cardano-cli's LocalTxMonitor query."""
        return json.loads(self.cli(self.target.era, "query", "tx-mempool", "--testnet-magic",
                                   self.args.magic, "--socket-path", self.socket(name), *query))

    def answers(self, tx):
        """(slot, the relay's answer, the control's answer) to `tx` at the same mempool slot."""
        for _ in range(20):
            before = self.slot("relay"), self.slot(CONTROL)
            if before[0] != before[1]:
                time.sleep(0.05)
                continue
            relay, stock = self.send_tx("relay", tx), self.send_tx(CONTROL, tx)
            if (self.slot("relay"), self.slot(CONTROL)) == before:
                return before[0], relay, stock
        raise cluster.Failure(f"no slot held still to compare {tx.label}")

    def refusal(self, tx):
        """Both refuse `tx` at the same mempool slot; whether with the same bytes."""
        slot, relay, stock = self.answers(tx)
        return {"txid": tx.id, "slot": slot, "relay": described(relay),
                "stock": described(stock), "identical": not relay[0] and relay == stock}

    def script_failure(self, tx):
        """Compare the replay data that each node gives for a phase-2 refusal."""
        slot, relay, stock = self.answers(tx)
        outputs = [self.cli_submit(name, tx)[1] for name in ("relay", CONTROL)]
        found = {"slot": slot, "identical_bytes": relay == stock, "relay": described(relay),
                 "stock": described(stock), "cardano_cli": [out[-600:] for out in outputs],
                 "phase2": all("ValidationTagMismatch" in out for out in outputs),
                 "same_replay_data": False}
        if not relay[0] and not stock[0]:
            decoded = [peers.decode(reason)[0] for _, reason in (relay, stock)]
            found["same_replay_data"] = shape(decoded[0]) == shape(decoded[1])
            found["relay_texts"], found["stock_texts"] = (
                [text[:900] for text in texts(value)] for value in decoded)
        return found

    def positions(self):
        """id: each (height, index, block hash) on the relay's chain."""
        found = {}
        for height, block in enumerate(self.local.snapshot()):
            for index, tx_id in enumerate(block["txs"]):
                found.setdefault(tx_id, []).append((height, index, block["hash"]))
        return found

    def seen_blocks(self, tx_id):
        """Blocks with the transaction, including abandoned ones. Only socket readers see bodies."""
        views = {"relay": self.local, CONTROL: self.observers[CONTROL]}
        found = {}
        for name, view in views.items():
            with view.lock:
                found[name] = [block["hash"] for block in view.blocks.values() if tx_id in block["txs"]]
        return found

    def included(self, ids, limit, buried=2, resubmit=True):
        """Wait until every id is on the relay's chain, with `buried` blocks after it. With
        `resubmit`, give a producer again what a fork took from it."""
        since = time.monotonic()

        def ready():
            nonlocal since
            found, height = self.positions(), len(self.local.snapshot())
            missing = [tx for tx in ids if tx not in found]
            if missing and resubmit and time.monotonic() - since > STALL:
                self.resubmit(missing)
                since = time.monotonic()
            return not missing and max(found[tx][0][0] for tx in ids) < height - buried
        self.until(f"{len(ids)} transactions in blocks", ready, limit, 0.1)

    def resubmit(self, missing):
        """A producer drops a transaction whose block a fork removed, and a relay announces it
        only once in a session. Give the producers, parents first, those that the relay already
        sent them. Only the Dingo launch restores a transaction from its own lost branch.
        The stock relay and Marrow in run mode need the submission again."""
        pending, stock = set(self.pool("relay")[2]), self.args.mode == "run"
        sent = {tx for p in self.producers for _, tx in self.taps[f"relay>{p}"].delivered()}
        for tx_id in missing:
            if tx_id not in sent or (tx_id not in pending and not stock):
                continue  # the relay's own failure: let the check see it
            nodes = [p for p in self.producers
                     if p in self.nodes and not self.has(p, [tx_id])[1][0]]
            if tx_id not in pending:
                nodes.append("relay")
            for node in nodes:
                tx = self.wallet.made[tx_id]
                if self.send_tx(node, tx)[0]:
                    self.resubmitted.append(f"{tx.label} to {node}")

    def announced(self):
        """(time, id) of every transaction that the relay announced to a producer."""
        return [entry for p in self.producers for entry in self.taps[f"relay>{p}"].announced()]

    # --- the phases ----------------------------------------------------------------------

    def drive(self):
        self.zero = time.monotonic() - (time.time() - self.start)
        self.local = LocalView("relay-local", str(self.socket("relay")), self.args.magic)
        phases = [self.outspent, self.dependents, self.rejections, self.expiry, self.held_monitor,
                  self.from_reader, self.full_pool, self.inclusion, self.budget, self.chains,
                  self.rollback]
        if self.args.mode == "run":  # both relays wait a minute after the reader's MsgInit
            phases.remove(self.from_reader)
            phases.insert(phases.index(self.chains), self.from_reader)
        try:
            self.fund()
            for phase in phases:
                self.note(phase.__name__)
                try:
                    phase()
                except cluster.NodeExit:
                    raise
                except Exception as error:  # a failed check; the later phases tell their own
                    self.check(f"the phase {phase.__name__} ran to its end", False,
                               error=f"{type(error).__name__}: {error}")
        except cluster.NodeExit:
            cluster.log(json.dumps(self.evidence, default=str))
            raise
        finally:
            self.local.stop()
            for probe in self.probes.values():
                probe.close()
            if self.snapshot:
                self.snapshot.close()

    def fund(self):
        def following():
            relay = self.observers["relay"].snapshot()
            return time.time() >= self.start + 5 and len(relay) >= 2 and all(
                cluster.follows(cluster.relation(relay, self.observers[p].snapshot()))
                for p in self.producers)
        self.until("the relay follows both producers", following, 60)
        self.local.start()
        keys = self.run / "testnet/utxo-keys/utxo1"
        net = ["--testnet-magic", self.args.magic]
        genesis = self.cli(self.target.era, "address", "build", "--payment-verification-key-file",
                           keys / "utxo.vkey", *net).strip()
        funds = json.loads(self.cli(self.target.era, "query", "utxo", "--address", genesis,
                                    "--output-json", "--socket-path", self.socket(CONTROL), *net))
        ref = max(funds, key=lambda point: funds[point]["value"]["lovelace"])
        self.params = json.loads(
            (self.config / "shelley-genesis.json").read_bytes())["protocolParams"]
        fee = self.params["minFeeB"] + self.params["minFeeA"] * self.params["maxTxSize"]
        self.wallet = wallet.Wallet(self.cli, self.run / "wallet", self.args.magic, fee,
                                    self.target.era)
        self.funding = wallet.Output(ref, funds[ref]["value"]["lovelace"], keys / "utxo.skey")

    def outspent(self):
        """A block spends the input of a pending transaction."""
        build = self.wallet.build
        pending = build("spends what a block will spend", [self.funding], [100 * ADA])
        child = build("child of the outspent one", [pending.outputs[0]], [10 * ADA])
        self.accept(pending)
        self.accept(child)
        rival = build("the rival, for a block", [self.funding], [50 * ADA])
        for producer in self.producers:
            if not (answer := self.send_tx(producer, rival))[0]:
                raise cluster.Failure(f"{producer} refused the rival: {described(answer)}")
        self.funding = rival.outputs[-1]  # confirmed once it is in a block
        since = time.monotonic()

        def buried():
            nonlocal since
            if places := self.positions().get(rival.id):
                return places[0][0] < len(self.local.snapshot()) - 2
            if time.monotonic() - since > 3:  # a fork removed its block: give it again
                for producer in self.producers:
                    if not self.has(producer, [rival.id])[1][0]:
                        self.send_tx(producer, rival)
                since = time.monotonic()
        self.until("the rival is on the chain, two blocks deep", buried, 90, 0.1)
        self.until("the control takes the block", lambda: any(
            rival.id in block["txs"] for block in self.observers[CONTROL].snapshot()), 30)
        relay = self.has("relay", [pending.id, child.id])[1]
        stock = self.has(CONTROL, [pending.id, child.id])[1]
        sizes = self.pool("relay")[1], self.pool(CONTROL)[1]
        for tx in (pending, child):
            self.dropped[tx.id] = self.accepted.pop(tx.id)
        announced = self.announced()
        self.check(
            "M5.01 a block that spends the input of a pending transaction removes it and its "
            "child, as from the stock pool",
            not any(relay) and not any(stock) and not announced,
            block=self.positions()[rival.id][0][0], relay_still_has=relay,
            stock_still_has=stock, relay_sizes=sizes[0], stock_sizes=sizes[1],
            announced_to_producers=len(announced))

    def dependents(self):
        build = self.wallet.build
        self.fan = build("fan-out", [self.funding], [100 * ADA] * 40)
        out = self.fan.outputs
        status, text = self.cli_submit("relay", self.fan)
        self.accept(self.fan, (CONTROL,))
        self.child = build("child", [out[0]], [10 * ADA, 10 * ADA])
        grandchild = build("grandchild", [self.child.outputs[0]], [5 * ADA])
        parent = build("late parent", [out[1]], [10 * ADA])
        orphan = build("child before its parent", [parent.outputs[0]], [5 * ADA])
        self.accept(self.child)
        self.accept(grandchild)
        early = self.refusal(orphan)
        self.accept(parent)
        self.accept(orphan)
        relay, stock = self.pool("relay"), self.pool(CONTROL)
        order = [self.fan, self.child, grandchild, parent, orphan]
        self.check("M5.02 a dependent chain is admitted in order, as by the stock node",
                   status == 0 and relay[2] == stock[2] == [tx.id for tx in order]
                   and relay[1] == stock[1],
                   cardano_cli_submit={"exit": status, "output": text[:200]},
                   order=[tx.label for tx in order], relay_sizes=relay[1], stock_sizes=stock[1],
                   relay_ids=relay[2], stock_ids=stock[2])
        self.check("M5.03 a child before its parent is refused with the stock bytes and "
                   "accepted after it", early["identical"], refusal=early)

    def rejections(self):
        build, out, slot = self.wallet.build, self.fan.outputs, self.slot("relay")
        cases = [
            ("duplicate", self.child),
            ("double spend of a pending input", build("double spend", [out[0]], [3 * ADA])),
            ("double spend with a fresh input", build("double spend and more",
                                                      [out[0], out[2]], [3 * ADA])),
            ("expired", build("expired", [out[2]], [3 * ADA], ttl=slot - 1)),
            ("not yet valid", build("early", [out[2]], [3 * ADA], not_before=slot + 1000)),
            ("over the size limit", build("large", [out[2]], [3 * ADA],
                                          metadata=self.params["maxTxSize"] + 500)),
            ("no witness of the spent output", build("unwitnessed", [out[2]], [3 * ADA],
                                                     sign_with=self.wallet.other)),
        ]
        before = self.pool("relay")
        results = {name: {**self.refusal(tx), "cardano_cli": self.cli_submit("relay", tx)[1][-400:]}
                   for name, tx in cases}
        after = self.pool("relay")
        self.refused.update({tx.id: tx for name, tx in cases if name != "duplicate"})
        self.check("M5.04 a duplicate is refused with the stock rejection bytes",
                   results["duplicate"]["identical"], refusal=results["duplicate"])
        doubles = [name for name, _ in cases if name.startswith("double spend")]
        self.check("M5.05 a double spend is refused with the stock rejection bytes",
                   all(results[name]["identical"] for name in doubles),
                   refusals={name: results[name] for name in doubles})
        others = [name for name, _ in cases if name != "duplicate" and name not in doubles]
        self.check("M5.06 expired, not yet valid, oversize and unwitnessed transactions are "
                   "refused with the stock rejection bytes",
                   all(results[name]["identical"] for name in others),
                   refusals={name: results[name] for name in others})
        in_pool = self.has("relay", list(self.refused))[1]
        self.check("M5.07 refused transactions never enter the pool",
                   before[1:] == after[1:] and not any(in_pool),
                   before=before[1], after=after[1], in_pool=sum(in_pool))

    def expiry(self):
        build, out = self.wallet.build, self.fan.outputs
        ttl = self.slot("relay") + EXPIRES_IN
        expiring = build("expires while pending", [out[3]], [10 * ADA], ttl=ttl)
        child = build("child of the expiring one", [expiring.outputs[0]], [5 * ADA])
        self.accept(expiring)
        self.accept(child)
        samples = {name: [] for name in ("relay", CONTROL)}

        def past():
            for name, seen in samples.items():
                answer = self.has(name, [expiring.id, child.id])
                if not seen or seen[-1] != answer:
                    seen.append(answer)
            return min(seen[-1][0] for seen in samples.values()) > ttl
        self.until(f"both pools pass slot {ttl}", past, 40, 0.05)
        for tx in (expiring, child):
            self.dropped[tx.id] = self.accepted.pop(tx.id)

        def left_at(seen):
            """The slot of the first answer without them, if both stayed in every answer below
            the TTL and were gone from then on."""
            gone = next((i for i, (_, found) in enumerate(seen) if found != [True, True]), 0)
            if gone and seen[gone][0] >= ttl > max(slot for slot, _ in seen[:gone]) and all(
                    found == [False, False] for _, found in seen[gone:]):
                return seen[gone][0]
        left = {name: left_at(seen) for name, seen in samples.items()}
        self.check(
            "M5.08 a pending transaction and its child leave the pool at the TTL, as in the "
            "stock pool", all(left.values()), ttl=ttl, left_at_slot=left, answers=samples)

    def quiet_await(self, name, held):
        """Leave a MsgAwaitAcquire of `held` waiting with nothing to answer. False if the node
        answered it without a change."""
        for _ in range(10):
            slot = self.slot(name)
            self.until(f"a new block at {name}", lambda: self.slot(name) != slot, 30)
            held.await_change()
            current = held.acquired(5)
            if current is None:
                return False
            held.await_change()
            answer = held.acquired(0.5)
            if answer is None:
                return True
            if answer == current:
                return False  # woken with the same slot and nothing new submitted
        return False

    def held_monitor(self):
        build, out = self.wallet.build, self.fan.outputs
        held = {name: self.monitor(name) for name in ("relay", CONTROL)}
        self.snapshot = held["relay"]
        first = {name: (monitor.acquire(), monitor.sizes()) for name, monitor in held.items()}
        later = build("added while a snapshot is held", [out[4]], [10 * ADA])
        self.accept(later)
        facts = {}
        for name, monitor in held.items():
            slot, sizes = first[name]
            self.until(f"a new block at {name}", lambda: self.slot(name) > slot, 30)
            fixed = (monitor.sizes() == sizes and not monitor.has(later.id)
                     and monitor.has(self.fan.id))
            current_has = self.has(name, [later.id])[1][0]
            monitor.await_change()
            woken = monitor.acquired(5)
            facts[name] = {
                "acquired_slot": slot, "held_sizes": sizes, "stayed_fixed": fixed,
                "pool_had_it": current_has, "reacquired_slot": woken,
                "reacquired_has_it": woken is not None and monitor.has(later.id),
                "waited_without_change": self.quiet_await(name, monitor)}
        awaited = build("added while a reader waits", [out[5]], [10 * ADA])
        sent = time.monotonic()
        self.accept(awaited)
        for name, monitor in held.items():
            for _ in range(5):
                slot = monitor.acquired(5)
                if slot is None or monitor.has(awaited.id):
                    break
                monitor.await_change()  # a block came first
            facts[name].update(woken_by_it=slot is not None and monitor.has(awaited.id),
                               woken_after_s=round(time.monotonic() - sent, 3))
        self.check(
            "M5.09 a held snapshot stays as acquired while blocks and transactions arrive, and "
            "MsgAwaitAcquire answers only a change, as on the stock node",
            all(f["stayed_fixed"] and f["pool_had_it"] and f["reacquired_has_it"]
                and f["reacquired_slot"] > f["acquired_slot"] and f["waited_without_change"]
                and f["woken_by_it"] for f in facts.values()),
            nodes=facts)
        held[CONTROL].close()
        self.snapshot_ids = self.pool("relay")[2]

    def from_reader(self):
        build, out = self.wallet.build, self.fan.outputs
        link = self.taps["reader>relay"]
        known = build("known to the relay and the reader", [out[8]], [10 * ADA])
        pinned = build("held by the relay alone", [out[7]], [10 * ADA])
        first = build("from the reader", [out[6]], [10 * ADA])
        conflict = build("from the reader, spends a pending input", [out[7]], [4 * ADA])
        then = build("from the reader, after a refused one", [first.outputs[0]], [5 * ADA])
        shared = [known]
        if self.fan.id in self.pool("relay")[2]:  # the reader needs the fan-out, and has none
            shared.insert(0, self.fan)
        self.accept(known)
        self.accept(pinned)
        for tx in (*shared, first):
            if not (answer := self.send_tx("reader", tx))[0]:
                raise cluster.Failure(f"the stock reader refused {tx.label}: {described(answer)}")
        in_flight = self.until(
            "the relay takes it from the reader",
            lambda: "pool" if self.has("relay", [first.id])[1][0]
            else "block" if first.id in self.positions() else None, 90, 0.01)
        self.accept(first, (CONTROL,))
        reader_took_conflict = self.send_tx("reader", conflict)[0]
        self.until("the relay asks the reader for the conflicting one",
                   lambda: conflict.id in {tx for _, tx in link.requested()}, 90)
        reader_took_then = self.send_tx("reader", then)[0]
        taken = self.until(
            "the relay takes the next one",
            lambda: "pool" if self.has("relay", [then.id])[1][0]
            else "block" if then.id in self.positions() else None, 90, 0.01)
        self.accept(then, (CONTROL,))
        refused = not self.has("relay", [conflict.id])[1][0]
        self.refused[conflict.id] = conflict
        requested = {tx for _, tx in link.requested()}
        offered = {tx for _, tx in link.announced()}
        held_back = [tx for tx in shared if tx.id in offered and tx.id not in requested]
        self.check(
            "M5.10 the relay takes in-flight transactions from a stock peer, does not ask for "
            "one it has, and keeps the session after an invalid one",
            reader_took_conflict and reader_took_then and refused
            and conflict.id not in {tx for _, tx in self.announced()}
            and len(held_back) == len(shared) and {first.id, then.id} <= requested
            and (self.args.relay == "stock" or (in_flight, taken) == ("pool", "pool")),
            first_seen_in=in_flight, last_seen_in=taken, reader_accepted_conflict=reader_took_conflict,
            conflict_in_relay_pool=not refused, offered_but_not_asked=[tx.label for tx in held_back],
            reader_offered=len(offered), relay_asked=len(requested),
            reader_connections=len({c for _, c, *_ in link.messages}))

    def full_pool(self):
        build, out = self.wallet.build, self.fan.outputs
        capacity = self.block_bytes()
        _, sizes, ids = self.pool("relay")
        ledger_bytes = sizes[1]
        retained = sum(retained_bytes(self.wallet.made[key].cbor) for key in ids)
        # Stop as soon as either admission rule runs out of space. A monitor
        # reports the ledger measure, not the additional retained outputs.
        for fit in range(18):
            tx = build(f"large {fit}", [out[10 + fit]], [50 * ADA], metadata=LARGE)
            each, charge = len(tx.cbor) + 3, retained_bytes(tx.cbor)
            if ledger_bytes + each > capacity or self.args.mode == "serve" and retained + charge > capacity:
                over = tx
                break
            self.accept(tx)
            ledger_bytes += each
            retained += charge
        else:
            raise cluster.Failure("the pressure payments did not fill a one-block pool")
        if not fit:
            raise cluster.Failure("the first pressure payment does not fit")
        if self.args.mode == "serve":
            # A payment in the gap between the two limits must wait in serve
            # mode even though its ledger measure fits. Disconnect that client
            # before the producers receive anything.
            room = capacity - retained
            pad = (room + capacity - ledger_bytes) // 2 - 260
            edge = build("retained outputs", [out[36]], [50 * ADA], metadata=pad)
            monitor_total = ledger_bytes + len(edge.cbor) + 3
            charged_total = retained + retained_bytes(edge.cbor)
            if not monitor_total <= capacity < charged_total:
                raise cluster.Failure("the boundary payment does not distinguish the two limits")
            with self.submission("relay") as pending:
                pending.submit(edge.cbor)
                waited = pending.answer(1) is None
            self.check("M5.25 retained outputs stop admission before the monitor measure is full",
                       waited and not self.has("relay", [edge.id])[1][0],
                       capacity=capacity, monitor_total=monitor_total, charged_total=charged_total)
            self.refused[edge.id] = edge
            if ledger_bytes + each <= capacity:
                # Bring the stock pool to the same waiting point with a payment
                # small enough to fit both. Keep the original overflow payment.
                fill = build("fill the shared room", [out[34]], [50 * ADA], metadata=room // 2)
                self.accept(fill)
                ledger_bytes += len(fill.cbor) + 3
                retained += retained_bytes(fill.cbor)
        if ledger_bytes + each <= capacity or self.pool("relay")[1][1] != ledger_bytes:
            raise cluster.Failure("the pressure payments do not reach the ledger limit")
        small = build("small, behind the large one", [out[38]], [2 * ADA])
        remote = build("from the reader into a full pool", [out[9]], [10 * ADA])
        leaving = build("its client leaves while it waits", [out[35]], [10 * ADA])
        if not (self.has("reader", [self.fan.id])[1][0] or self.fan.id in self.positions()):
            self.send_tx("reader", self.fan)  # the reader needs the parent too
        relay, stock = self.pool("relay"), self.pool(CONTROL)
        measures = {name: self.measures(name) for name in ("relay", CONTROL)}
        cli_info = {name: self.cli_pool(name, "info") for name in ("relay", CONTROL)}
        sessions = {name: {"large": self.submission(name), "small": self.submission(name)}
                    for name in ("relay", CONTROL)}
        answers = {}
        gone = {name: self.submission(name) for name in sessions}

        def poll():
            for name, pair in sessions.items():
                for which, session in pair.items():
                    if (name, which) not in answers and (answer := session.answer(0)):
                        answers[name, which] = (self.since_start(), answer)
            return answers
        try:
            for name, pair in sessions.items():
                pair["large"].submit(over.cbor)
            time.sleep(0.2)  # the large one waits first
            for name, pair in sessions.items():
                pair["small"].submit(small.cbor)
            time.sleep(0.2)
            for session in gone.values():
                session.submit(leaving.cbor)
            reader_took = self.send_tx("reader", remote)[0]
            began, slots = time.monotonic(), {name: self.slot(name) for name in sessions}

            def blocks_passed():
                poll()
                return time.monotonic() - began >= 4 and all(
                    self.slot(name) > slot for name, slot in slots.items())
            self.until("blocks pass while both wait", blocks_passed, 30, 0.05)
            # The two stock peers start their one-minute TxSubmission2 timers independently.
            # If just one asks, the fan-out can land on only the losing side of a slot battle.
            # Hold both requests until the two peers are ready, early in a one-second slot.
            # This consumes part of the same 150 s allowance, not an extra timeout.
            deadline = time.monotonic() + 150
            # Local close alone does not tell us when the remote mux saw
            # EOF. Keep both pools full until the servers close their ends.
            closed = {}
            for name, session in gone.items():
                try:
                    closed[name] = session.disconnect_pending(10)
                except TimeoutError as exc:
                    raise cluster.Failure(f"{name}: pending submission stayed open after EOF") from exc
                finally:
                    session.close()
            disconnected_at = self.since_start()
            pulls = [self.taps[f"relay>{p}"] for p in self.producers]
            self.until("both producers request ids before release",
                       lambda: time.time() % 1 < 0.2 and all(link.waiting() for link in pulls),
                       deadline - time.monotonic())
            poll()
            waiting = sorted(f"{name} {which}" for name in sessions for which in ("large", "small")
                             if (name, which) not in answers)
            absent = {name: not any(self.has(name, [over.id, small.id])[1]) for name in sessions}
            kept_out = not (self.has("relay", [remote.id])[1][0] or remote.id in self.positions())
            asked = {p: self.taps[f"relay>{p}"].first_request() for p in self.producers}
            quiet = not self.announced()
            checked_at = self.since_start()
            for link in pulls:
                link.release()
            try:
                self.until("blocks make room for both", lambda: len(poll()) == 4, deadline - time.monotonic(), 0.05)
            except cluster.Failure:
                # A rollback can remove the fan-out and leave the control's
                # full pool intact. Keep the evidence before inclusion() can
                # resubmit anything. Do not count a resubmission as a pass.
                pools = {name: self.pool(name)[2] for name in (*self.producers, "relay", CONTROL)}
                self.evidence["capacity timeout"] = {
                    "answered": {f"{name} {which}": [at, answer[0]]
                                 for (name, which), (at, answer) in answers.items()},
                    "pending": {name: [self.wallet.made[tx].label if tx in self.wallet.made else tx
                                       for tx in ids] for name, ids in pools.items()},
                    "fan_out_sent": {p: [self.since_start(at) for at, tx in self.taps[f"relay>{p}"].delivered()
                                         if tx == self.fan.id] for p in self.producers},
                    "fan_out_blocks": self.seen_blocks(self.fan.id),
                    "fan_out_on_chain": self.fan.id in self.positions()}
                raise
        finally:
            for pair in sessions.values():
                for session in pair.values():
                    session.close()
            for session in gone.values():
                session.close()
        accepted = all(answer[0] for _, answer in answers.values())
        if accepted:
            self.accepted[over.id], self.accepted[small.id] = over, small
        self.order = (over.id, small.id)
        self.check(
            "M5.11 a full one-block pool holds local submissions in order while blocks pass, "
            "and takes them once blocks make room, as the stock node",
            relay[1][0] == stock[1][0] == capacity and relay[1:] == stock[1:]
            and measures["relay"] == measures[CONTROL]
            and self.probe("relay").version == self.probe(CONTROL).version
            and len(waiting) == 4 and all(absent.values()) and accepted
            and quiet,
            capacity=capacity, relay_sizes=relay[1], stock_sizes=stock[1], large_bytes=each,
            large_accepted_before_full=fit, retained_bytes=retained,
            measures=measures, node_to_client_version=self.probe("relay").version,
            cardano_cli_info=cli_info, waiting_after_blocks=waiting,
            neither_in_pool=absent, released_to_producers_at_s=checked_at,
            announced_to_producers_before=not quiet,
            producers_asked_at_s={p: at and self.since_start(at) for p, at in asked.items()},
            answered_at_s={f"{n} {w}": at for (n, w), (at, _) in answers.items()})
        arrived = self.until("the reader's transaction reaches the relay", lambda: (
            "pool" if self.has("relay", [remote.id])[1][0]
            else "block" if remote.id in self.positions() else None), 150, 0.01)
        self.accepted[remote.id] = remote
        requested = {tx for _, tx in self.taps["reader>relay"].requested()}
        self.check(
            "M5.12 a full pool keeps a stock peer's transaction out and takes it once blocks "
            "make room",
            reader_took and kept_out and remote.id in requested,
            reader_accepted=reader_took, out_while_full=kept_out, then_seen_in=arrived,
            relay_asked_the_reader=remote.id in requested)
        slot = self.slot("relay")
        self.until("more blocks", lambda: self.slot("relay") >= slot + 3, 60, 0.1)
        self.refused[leaving.id] = leaving
        found = {name: self.has(name, [leaving.id])[1][0] for name in ("relay", CONTROL)}
        self.check(
            "M5.20 a submission whose client disconnects while the pool is full leaves no "
            "transaction behind, as on the stock node",
            all(closed.values()) and not any(found.values()) and leaving.id not in self.positions(),
            was_waiting=all(closed.values()), closed_without_reply=closed,
            disconnected_at_s=disconnected_at, in_pool_later=found,
            in_a_block=leaving.id in self.positions())

    def inclusion(self):
        accepted, others = dict(self.accepted), {**self.refused, **self.dropped}
        self.included(accepted, 150)
        time.sleep(1)  # the reference node takes the last block
        found = self.positions()
        stock = {tx: block["hash"] for block in self.observers[CONTROL].snapshot()
                 for tx in block["txs"]}
        once = {tx for tx, places in found.items() if len(places) == 1}
        links = [(parent, child) for child, tx in accepted.items()
                 for parent in parents(tx.cbor) if parent in accepted]
        out_of_order = [(accepted[p].label, accepted[c].label) for p, c in links
                        if found[p][0][:2] >= found[c][0][:2]]
        if self.order and found[self.order[0]][0][:2] >= found[self.order[1]][0][:2]:
            out_of_order.append(("large one that waited", "small one behind it"))
        seen = {tx for view in (self.local, self.observers[CONTROL])
                for block in list(view.blocks.values()) for tx in block["txs"]}
        self.check(
            "M5.13 every accepted transaction is in one block, parents first, and no refused "
            "or expired one is in any block",
            accepted.keys() <= once and not out_of_order and not others.keys() & seen
            and all(stock.get(tx) == found[tx][0][2] for tx in accepted),
            accepted=len(accepted), parent_child_pairs=len(links), out_of_order=out_of_order,
            refused_or_expired_in_a_block=[others[tx].label for tx in others.keys() & seen],
            blocks=len({found[tx][0][0] for tx in accepted}),
            transactions={accepted[tx].label: found[tx][0][:2] for tx in accepted if tx in found})

        announced = self.announced()
        offered = {tx for _, tx in announced}
        sent = {tx for p in self.producers for _, tx in self.taps[f"relay>{p}"].delivered()}
        late = [(tx, self.since_start(at)) for at, tx in announced
                if tx in self.local.held(at - 0.5)]
        sizes = {tx: size for p in self.producers
                 for tx, size in self.taps[f"relay>{p}"].announced_sizes().items()}
        self.check(
            "M5.14 the relay announced and sent every accepted transaction to a producer, never "
            "a refused one, and none after it was on the chain",
            accepted.keys() <= offered and accepted.keys() <= sent
            and not offered & self.refused.keys() and not late,
            announced=len(offered), bodies_sent=len(sent),
            not_announced=[accepted[t].label for t in accepted.keys() - offered],
            not_sent=[accepted[t].label for t in accepted.keys() - sent],
            refused_announced=[self.refused[t].label for t in offered & self.refused.keys()],
            announced_after_the_block=late,
            announced_size_minus_item_length=sorted(
                {sizes[t] - len(wire.tx_item(self.target.index, accepted[t].cbor))
                 for t in accepted.keys() & sizes.keys()}))

        def empty():
            return self.pool("relay")[1][1:] == (0, 0) == self.pool(CONTROL)[1][1:]
        cleared = True
        try:
            self.until("empty pools", empty, 15)
        except cluster.Failure:
            cleared = False
        left = self.has("relay", list(accepted))[1]
        info = self.cli_pool("relay", "info")
        exists = self.cli_pool("relay", "tx-exists", self.fan.id)
        self.check(
            "M5.15 the pool is empty after inclusion: no transaction, no bytes, not one id",
            cleared and not any(left) and info["numberOfTxs"] == 0 and info["sizeInBytes"] == 0
            and not exists["exists"],
            relay=self.pool("relay")[1], stock=self.pool(CONTROL)[1], ids_left=sum(left),
            cardano_cli_info=info, cardano_cli_tx_exists=exists)
        self.after_inclusion()
        again = {tx.label: self.refusal(tx) for tx in (self.fan, self.child)}
        self.check(
            "M5.17 an included transaction submitted again is refused with the stock "
            "rejection bytes", all(r["identical"] for r in again.values()), refusals=again)

    def after_inclusion(self):
        monitor, ids = self.snapshot, self.snapshot_ids
        still = all(monitor.has(tx) for tx in ids)
        walked = monitor.walk()
        same = [wire.txid(tx) for tx in walked] == ids and all(
            tx == self.accepted[wire.txid(tx)].cbor for tx in walked)
        monitor.await_change()
        slot = monitor.acquired(5)
        gone = slot is not None and not any(monitor.has(tx) for tx in ids)
        self.check(
            "M5.16 a snapshot held across inclusion still has its transactions, byte for byte, "
            "until it is acquired again", ids and still and same and gone,
            transactions=len(ids), still_present=still, bytes_as_submitted=same,
            bytes=sum(map(len, walked)), after_reacquiring_gone=gone, reacquired_slot=slot)
        monitor.release()

    def budget(self):
        """Plutus mints: more units than a transaction may declare, then one unit short of what
        the script needs in each dimension, then exactly what it needs."""
        source, collateral = self.fan.outputs[28], self.fan.outputs[29]
        script = self.run / "wallet/always-succeeds.plutus"
        script.write_text(json.dumps({"type": "PlutusScriptV1", "description": "",
                                      "cborHex": ALWAYS_SUCCEEDS}))
        policy = self.cli("hash", "script", "--script-file", script).strip()
        pparams, socket = self.run / "wallet/pparams.json", self.socket(CONTROL)
        self.cli(self.target.era, "query", "protocol-parameters", "--testnet-magic",
                 self.args.magic, "--socket-path", socket, "--out-file", pparams)
        most = json.loads(pparams.read_bytes())["maxTxExecutionUnits"]
        needs = self.wallet.cost(source, collateral, policy, script, socket)  # (steps, memory)

        def mint(label, units):
            return self.wallet.mint(label, source, collateral, policy, script, units=units,
                                    fee=SCRIPT_FEE, pparams=pparams)
        over = mint("mint over the maximum", (most["steps"], most["memory"] + 1))
        short = [mint("mint one step short", (needs[0] - 1, needs[1])),
                 mint("mint one memory unit short", (needs[0], needs[1] - 1))]
        refused = [over, *short]
        result = {**self.refusal(over), "cardano_cli": self.cli_submit("relay", over)[1][-600:]}
        self.check("M5.21 a transaction that declares more execution units than a transaction "
                   "may is refused with the stock rejection bytes", result["identical"],
                   maximum=most, refusal=result)
        failures = {tx.label: self.script_failure(tx) for tx in short}
        left = self.has("relay", [tx.id for tx in refused])[1]
        self.check(
            "M5.22 a script that needs one unit more than declared, in steps or in memory, fails "
            "phase 2 on both nodes, with identical refusal bytes",
            all(f["identical_bytes"] and f["phase2"] for f in failures.values()) and not any(left),
            needs={"steps": needs[0], "memory": needs[1]}, failures=failures)
        exact = mint("mint with exactly its units", needs)
        self.accept(exact)
        self.included([exact.id], 90)
        sent = {tx for p in self.producers for _, tx in self.taps[f"relay>{p}"].delivered()}
        self.check(
            "M5.23 the same mint with exactly the units it needs is accepted by both nodes, sent "
            "to a producer and included", exact.id in sent and self.pool("relay")[1][2] == 0,
            block=self.positions()[exact.id][0][:2], sent_to_a_producer=exact.id in sent)

    def dependent_chain(self, label, source, length):
        made = []
        for index in range(length):
            tx = self.wallet.build(f"{label} {index}", [source], [])
            made.append(tx)
            source = tx.outputs[0]
        return made

    def chains(self):
        out = self.fan.outputs
        local = self.dependent_chain("local chain", out[30], CHAIN)
        remote = self.dependent_chain("peer chain", out[31], CHAIN)
        for name, chain in (("relay", local), ("reader", remote)):
            with self.submission(name) as session:
                for tx in chain:
                    session.submit(tx.cbor)
                    answer = session.answer(60)
                    if not (answer and answer[0]):
                        raise cluster.Failure(f"{name} did not take {tx.label}: "
                                              f"{answer and described(answer)}")
        self.included([tx.id for tx in local + remote], 120)
        found = self.positions()
        ordered = all(found[a.id][0][:2] < found[b.id][0][:2]
                      for chain in (local, remote) for a, b in zip(chain, chain[1:]))
        once = all(len(found[tx.id]) == 1 for tx in local + remote)
        requested = {tx for _, tx in self.taps["reader>relay"].requested()}
        sent = {tx for p in self.producers for _, tx in self.taps[f"relay>{p}"].delivered()}
        both = [tx.id for tx in local + remote]
        self.accepted.update({tx.id: tx for tx in local + remote})
        self.check(
            "M5.18 a dependent chain longer than the announcement window reaches blocks in "
            "order, from a local client and from a peer",
            ordered and once and {tx.id for tx in remote} <= requested and set(both) <= sent
            and self.pool("relay")[1][2] == 0,
            length=CHAIN, in_order=ordered, once=once, not_sent_to_a_producer=len(set(both) - sent),
            blocks_of_local=len({found[tx.id][0][0] for tx in local}),
            blocks_of_peer=len({found[tx.id][0][0] for tx in remote}))
        # The stock reader announced its transactions to the relay, the relay to the producers.
        stock = self.taps["reader>relay"].announced_sizes()
        relay = {tx: size for p in self.producers
                 for tx, size in self.taps[f"relay>{p}"].announced_sizes().items()}
        compared = stock.keys() & relay.keys()

        def over_the_item(sizes):
            return sorted({sizes[tx] - len(wire.tx_item(self.target.index, self.wallet.made[tx].cbor))
                           for tx in sizes.keys() & self.wallet.made.keys()})
        self.check(
            "M5.24 the relay announces each transaction with the size that a stock node announces "
            "for it", {tx.id for tx in remote} <= compared
            and all(relay[tx] == stock[tx] for tx in compared),
            compared=len(compared), relay_minus_stock=sorted({relay[tx] - stock[tx]
                                                              for tx in compared}),
            announced_size_minus_item_length={"relay": over_the_item(relay),
                                              "stock": over_the_item(stock)})

    def rollback(self):
        lost, kept = self.producers
        build = self.wallet.build
        parent = build("on the abandoned branch", [self.fan.outputs[39]], [30 * ADA])
        child = build("its child", [parent.outputs[0]], [20 * ADA])
        both = [parent.id, child.id]
        self.until("an empty pool", lambda: self.pool("relay")[1][2] == 0, 30)
        link = self.taps[f"relay>{kept}"]
        # A held reply must not run out a time limit: hold only what answers a request that
        # waits without one (ChainSync MustReply, a blocking MsgRequestTxIds).
        self.until(f"{kept} waits for the relay", link.waiting, 30, 0.002)
        connections = link.connections()
        link.hold("client", "server")  # it never sees these from the relay until the switch
        for producer_link in self.links[kept]:
            producer_link.mute()
        cut = time.monotonic()
        self.accept(parent, ("relay",))
        # No resubmission here: it would reach the producer that must not see these yet.
        self.included([parent.id], 40, buried=0, resubmit=False)
        self.accept(child, ("relay",))  # in a later block of the abandoned branch
        self.included(both, 40, buried=0, resubmit=False)
        abandoned = self.positions()
        self.nodes.pop(lost).stop()
        self.until("the other branch is longer",
                   lambda: len(self.observers[kept].snapshot()) > len(self.local.snapshot()), 60, 0.1)
        mine, other = self.local.snapshot(), self.observers[kept].snapshot()
        depth = len(mine) - cluster.common_prefix(mine, other)
        if depth > self.args.k:
            raise cluster.Failure(f"the relay's branch has {depth} blocks, over k: no switch")
        rollbacks = len(self.local.rollbacks)
        for producer_link in self.links[kept]:
            producer_link.deliver()
        self.until("the relay switches", lambda: len(self.local.rollbacks) > rollbacks
                   and not set(both) & self.positions().keys(), 30, 0.005)
        switched = time.monotonic()
        restore = self.args.mode == "serve"
        if restore:
            self.until("both return to the pool", lambda: all(self.has("relay", both)[1]), 10)
        returned = self.pool("relay")[2]
        link.release()
        if restore:
            self.included(both, 60, resubmit=False)
            self.until("an empty pool", lambda: self.pool("relay")[1][2] == 0, 15)
        else:
            time.sleep(8)
        found = self.positions()
        reannounced = sorted({tx for at, tx in link.announced() if tx in both and at > switched})
        facts = dict(
            cut_at_s=self.since_start(cut), switched_at_s=self.since_start(switched), depth=depth,
            abandoned_blocks=[abandoned[tx][0][0] for tx in both],
            pool_after_the_switch=[self.accepted[tx].label for tx in returned
                                   if tx in self.accepted],
            announced_after_the_switch=len(reannounced),
            final_blocks=[found[tx][0][:2] if tx in found else None for tx in both],
            left_in_pool=self.has("relay", both)[1],
            connections_to_the_other_producer=[connections, link.connections()])
        if restore:
            self.check(
                "M5.19 after a switch of branches the Dingo launch takes the abandoned transactions "
                "back, parent first, announces them again, and they reach the new chain",
                returned == both and set(reannounced) == set(both)
                and abandoned[parent.id][0][0] < abandoned[child.id][0][0]
                and all(len(found[tx]) == 1 for tx in both)
                and found[parent.id][0][:2] < found[child.id][0][:2]
                and not any(facts["left_in_pool"]), **facts)
        else:
            self.check("M5.19 a cardano-node launch drops transactions of an abandoned branch",
                       not set(both).intersection(returned) and not reannounced
                       and not set(both) & found.keys() and not any(facts["left_in_pool"]), **facts)

    # --- the report --------------------------------------------------------------------------

    def report(self):
        report, checks = super().report()
        unread = [failure for link in self.taps.values() for failure in link.failures]
        if unread:
            checks["the taps read every TxSubmission2 message"] = False
        if self.target.era == "babbage":
            checks.pop("the chain reached Conway", None)
            checks["the chain stayed in Babbage"] = list(report["blocks"]["by_era"]) == ["Babbage"]
        report["m5"] = {"checks": self.evidence, "unread_tap_messages": unread,
                        "node": self.release["node"], "era": self.target.era, "mode": self.args.mode,
                        "protocol_version": self.target.protocol,
                        "resubmitted_after_a_fork": self.resubmitted}
        checks.update(self.verdicts)
        return report, checks


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--relay", choices=("marrow", "stock"), default="marrow")
    parser.add_argument("--marrow", type=Path, help="marrow binary or release prefix")
    parser.add_argument("--node", choices=sorted(TARGETS), default="10.5.3",
                        help="the stock release of the network (10.1.4: Babbage)")
    parser.add_argument("--mode", choices=("run", "serve"), default="run",
                        help="how to start Marrow")
    parser.add_argument("--keep", type=Path, help="copy configurations, logs and the report "
                        "to DIR (never keys or transaction files)")
    args = parser.parse_args(argv)
    if args.relay == "marrow" and not args.marrow:
        parser.error("--relay marrow needs --marrow")
    if args.relay == "stock" and args.mode == "serve":
        parser.error("--mode serve starts Marrow")
    target = TARGETS[args.node]
    # Both releases are fetched while there is still a network.
    cluster.APEX_PROFILE, cluster.NODE_RELEASE = target.apex, target.generator
    generator = cluster.pinned_inputs()[0] / "cardano-cli"
    cluster.NODE_RELEASE = args.node
    cluster.pinned_inputs()
    # Conway from genesis, or Babbage's protocol version for the whole run.
    options = ["--relay", args.relay, "--no-tx",
               "--conway-epoch", "0" if target.era == "conway" else "1"]
    if args.marrow:
        options += ["--marrow", str(args.marrow)]
    if args.keep:
        options += ["--keep", str(args.keep)]
    settings = cluster.parse_args(options)
    settings.mode, settings.generator = args.mode, generator
    cluster.Cluster = Exercise  # inside() keeps the namespaces, the tmpfs and the cleanup
    if cluster.MOUNT_MARK in os.environ:
        return cluster.inside(settings, Path(os.environ.pop(cluster.MOUNT_MARK)))
    mount = tempfile.mkdtemp(prefix="marrow-txexercise.")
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
