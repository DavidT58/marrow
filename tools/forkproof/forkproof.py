#!/usr/bin/env python3
"""A live private k-limit branch switch, compared beyond the tip (M4).

    forkproof.py --marrow PATH [--depth k|k+1] [--order minority|majority]
                 [--span boundary|window] [--kill after|switch] [--keep DIR]
    forkproof.py --marrow PATH --all [--only NAMES] [--jobs N] [--keep DIR]

PATH is a marrow binary or a release prefix with bin/marrow and lib/. --all runs the nine
scenarios of scenarios(): each depth, order and span, and a kill during the switch.

A run makes the private chain of tools/cluster (user, network, mount and pid namespaces with
loopback only; disposable keys on a tmpfs; the pinned cardano-node 10.5.3) with three stock
block producers. Marrow and an unmodified stock node, the control, each follow every producer
through their own proxies. A stock node follows Marrow downstream.

At a slot chosen from the stock leader schedule, so that both sides lead the blocks that the
scenario needs, the proxies cut the other side (--order minority: producers 2 and 3; majority:
producer1) off both relays: they hold its chain announcements and the transaction protocol. Each
side gets one of two transactions that spend the same output: a payment to a new stake credential
that it registers and delegates, a pool re-registration, and an info action on the relays' side or
a DRep and vote delegation on the other. When both relays hold exactly --depth blocks past the
fork point, the proxies also hold the announcements of their side; the producers forge on. When
the other side is longer and holds its transaction, the proxies deliver its announcements: up to
k both relays must switch, one block beyond k both must keep their branch. --span puts the fork
over an epoch boundary, or over the slot where the candidate nonce of the next epoch stops
changing. Both sides lead more than --depth blocks within 3k/f slots of the fork point: a node
cannot forecast further, so it would refuse a sparser branch whatever k is.

Marrow and the control are compared before and after the heal, after a SIGKILL of Marrow and a
restart with no peer, and again two epochs later:
- every probe of tools/clients/matrix.py at the common point, byte for byte (all local versions,
  era queries with chain arguments, acquisitions, the volatile and immutable tips);
- the documents of tools/state/epoch.py (accounts, rewards, pools, stake snapshots, nonces,
  pots, governance and their cross-checks), stake-address-info, the UTxO set and the served
  block bytes;
- sessions that hold the old tip, an old-branch block and the oldest block that can be acquired
  across the heal: every answer before and after, and MsgReAcquire of every relevant point;
- node-to-client readers that stand at the old tip, on the old branch, at the fork point and
  before it: the roll back and roll forward sequence of each;
- a sampler that acquires the volatile tip of both and compares the full ledger state, nonces,
  UTxO set and stake snapshots of every point that both showed.
The stock epoch documents at the end of each branch are in the report (branch_ends).
--kill switch kills Marrow at the first sign of the switch and compares what it recovers.

Offline once the pinned node is cached. stdout: one JSON report. --keep gets the report, the
documents and matrix results of each checkpoint and the logs, never keys. Exit status: 0 all
checks pass, 1 a check fails, 2 inconclusive (the stock chain did not take the scenario's shape;
--all makes a new chain), 125 the harness fails.
"""

import argparse
import ctypes
import http.server
import json
import os
import random
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import probes  # first: it puts tools/cluster, tools/state and tools/reference on the path

import cluster
import epoch
import peers
import reference

CONTROL_PORT, ANCHOR_PORT = 3030, 8099
ANCHOR = b"marrow forkproof"  # the info action's anchor document
TX_SUBMISSION = 4
SIDES = {"minority": (["producer1"], ["producer2", "producer3"]),
         "majority": (["producer2", "producer3"], ["producer1"])}
RELAYS = ("control", "relay")
FORK_EPOCH = 3  # rewards of the genesis stake are paid from epoch 3 on
FORK_EPOCHS = 4  # how many epochs to look for a cut before the scenario is inconclusive


class Stopped(cluster.Failure):
    """A check without which the run cannot continue failed."""


class Inconclusive(Stopped):
    """The stock nodes' chain did not take the shape that the scenario needs."""


class Anchor(http.server.BaseHTTPRequestHandler):
    """The anchor document: cardano-cli fetches it when it builds a transaction with a
    proposal, and only loopback exists."""

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", str(len(ANCHOR)))
        self.end_headers()
        self.wfile.write(ANCHOR)

    def log_message(self, *_):
        pass


def branch_depth(text, k):
    return {"k": k, "k+1": k + 1}.get(text) or int(text)


def shape_holds(near, far, cut, depth, limit, horizon):
    """Whether a cut at `cut` gives the scenario's shape with these leader slots: the relays'
    side leads its first `depth` blocks around `limit`, and the other side leads more than that
    within `horizon` slots after the fork point."""
    if cut in near or cut in far:  # the cut falls between blocks
        return False
    fork = max((s for s in (*near, *far) if s < cut), default=None)
    mine = [s for s in near if s > cut]
    other = [s for s in far if s > cut]
    return (fork is not None and len(mine) >= depth and mine[0] < limit <= mine[depth - 1]
            and len(other) > depth and other[depth] < fork + horizon)


def best_cut(near, far, odds, first, end, depth, limit, horizon):
    """(chance, cut) of the best cut from slot `first` before `limit`, earliest first. The
    schedule `near`, `far` is known before slot `end`; later slots are drawn with the `odds`
    that each side leads one."""
    rng = random.Random(0)

    def drawn(p):
        return [s for s in range(end, end + 2 * horizon) if rng.random() < p]

    samples = [(near + drawn(odds[0]), far + drawn(odds[1])) for _ in range(300)]
    found = [(sum(shape_holds(*sample, cut, depth, limit, horizon) for sample in samples)
              / len(samples), -cut) for cut in range(first, limit)]
    chance, cut = max(found, default=(0, 0))
    return chance, -cut


def ledger_summary(document):
    """The nonces, stake and ledger figures of an epoch document."""
    pools = document["distribution"]["pools"]
    return {"point": document["point"], "era": document["era"], "epoch": document["epoch"],
            "protocol": document["protocol"]["current"], "nonces": document["nonces"],
            "stake": {name: document["snapshots"][name]["stake"]
                      for name in ("mark", "set", "go", "now")},
            "distribution": {pool: item["share"] for pool, item in pools.items()},
            "pots": document["pots"], "blocks": document["blocks"],
            "accounts": document["accounts"], "governance": document.get("governance")}


class PartitionLink(peers.Link):
    """A peers.Link whose rule sees what either end sends, so that a partition also stops the
    gossip of transactions, which flows from the initiator."""

    def verdict(self, stream, unit, from_target):
        return peers.HOLD if self.rule and self.rule(stream, unit[8:]) else unit


def announcements(protocol, body):
    """ChainSync roll forward and roll backward; blocks, transactions, KeepAlive and the
    handshake pass."""
    return protocol == peers.REMOTE_CHAIN_SYNC and body[:2] in peers.ANNOUNCEMENTS


def partitioned(protocol, body):
    """Chain announcements and everything of TxSubmission2."""
    return protocol == TX_SUBMISSION or announcements(protocol, body)


class Fork(cluster.Cluster):
    def __init__(self, args, run, stock, release, apex):
        super().__init__(args, run, stock, release, apex)
        self.near, self.far = SIDES[args.order]
        self.depth = branch_depth(args.depth, args.k)
        self.switching = self.depth <= args.k
        self.proof = run / "proof"
        self.checks, self.results = {}, {}
        self.readers, self.held, self.samplers = {}, {}, {}
        self.wallets = {}  # side: {address, stake: key hash, txid}
        self.stake_addresses, self.ends = {}, {}  # ends: branch: stock epoch document

    def log(self, message):
        cluster.log(f"[{self.args.name} @{time.time() - self.start:.1f}] {message}")

    def check(self, name, ok, detail=None):
        self.checks[name] = bool(ok)
        self.log(f"{'pass' if ok else 'FAIL'}: {name}"
                 + (f": {json.dumps(detail, default=str)[:600]}" if detail and not ok else ""))
        return bool(ok)

    def require(self, name, ok, detail=None):
        """A check without which the run cannot continue."""
        if not self.check(name, ok, detail):
            raise Stopped(name)

    def shape(self, name, ok, detail=None):
        """A precondition of the scenario that the stock nodes alone decide."""
        if not ok:
            self.log(f"inconclusive: not {name}: {json.dumps(detail, default=str)[:600]}")
            raise Inconclusive(name)
        self.check(name, ok)

    # The network

    def prepare_marrow(self):
        super().prepare_marrow()
        library = self.marrow_bin.parents[1] / "lib"
        if library.is_dir():
            paths = [str(library), self.marrow_env["LD_LIBRARY_PATH"]]
            self.marrow_env["LD_LIBRARY_PATH"] = ":".join(filter(None, paths))

    def plan(self):
        relay_port = cluster.RELAY_PORT
        majority = {"producer2": [relay_port + 3], "producer3": [relay_port + 2]}
        for i, name in enumerate(self.producers, 1):
            port, delay = relay_port + i, self.args.delay
            # Relay to producer and back, control to producer and back.
            self.links[name] = [PartitionLink(4000 + i, port, delay),
                                PartitionLink(4100 + i, relay_port, delay),
                                PartitionLink(4200 + i, port, delay),
                                PartitionLink(4300 + i, CONTROL_PORT, delay)]
            keys = self.run / f"testnet/pools-keys/pool{i}"
            self.stock_node(name, port, [4100 + i, 4300 + i, *majority.get(name, [])],
                            ["--shelley-kes-key", keys / "kes.skey",
                             "--shelley-vrf-key", keys / "vrf.skey",
                             "--shelley-operational-certificate", keys / "opcert.cert"])
        config, topology = self.write_node("relay", [4000 + i for i in (1, 2, 3)])
        argv = self.run_argv(self.marrow_bin, "relay", relay_port, config, topology)
        self.nodes["relay"] = cluster.Node("relay", self.run / "relay", argv, self.marrow_env)
        self.stock_node("control", CONTROL_PORT, [4200 + i for i in (1, 2, 3)])
        self.stock_node("reader", cluster.READER_PORT, [relay_port])

    def observe(self):
        for name in self.nodes:
            self.observers[name] = peers.Observer(name, str(self.socket(name)), self.args.magic)
            self.observers[name].start()

    def chain(self, name):
        return self.observers[name].snapshot()

    def tip(self, name):
        chain = self.chain(name)
        return chain[-1]["hash"] if chain else None

    def ever_adopted(self, name):
        observer = self.observers[name]
        with observer.lock:
            return set(observer.adopted)

    def relay_links(self):
        return [link for name in self.producers for link in self.links[name][:2]]

    def mute(self, names):
        """Hold the chain announcements between `names` and both relays: the relays' chains
        stop while the producers forge on. (A producer that stops forging while its chain is
        more than 3k/f slots old cannot know the current slot and never forges again.)"""
        for name in names:
            for link in self.links[name]:
                link.rule = announcements

    def unmute(self, names):
        for name in names:
            for link in self.links[name]:
                link.deliver()

    def settle(self, names, quiet=2.0, limit=60):
        """Wait until the chains of `names` have not changed for `quiet` seconds."""
        seen, since = None, time.monotonic()

        def still():
            nonlocal seen, since
            tips = [self.tip(name) for name in names]
            if tips != seen:
                seen, since = tips, time.monotonic()
            return time.monotonic() - since >= quiet

        return self.wait(still, limit)

    def agreed(self, names, tip=None, limit=60):
        """Wait until `names` have the same tip, `tip` when given."""
        return self.wait(lambda: len({self.tip(n) for n in names}) == 1
                         and (tip is None or self.tip(names[0]) == tip), limit)

    def forging(self, names, on):
        """Make `names` forge or stop: a SIGHUP makes the node read its credentials again,
        and without the KES key it stays up and forges nothing."""
        for name in names:
            key = self.run / f"testnet/pools-keys/pool{self.producers.index(name) + 1}/kes.skey"
            held = key.with_name("kes.skey.held")
            source, target = (held, key) if on else (key, held)
            if source.exists():
                source.rename(target)
                self.nodes[name].process.send_signal(signal.SIGHUP)
        self.log(f"forging {'on' if on else 'off'}: {', '.join(names)}")

    def stop_node(self, name):
        node = self.nodes.pop(name)
        node.stop()
        return node

    # The transactions: one on the common chain, then one on each branch.

    def genesis_value(self, era, key):
        genesis = json.loads(self.genesis[era][0].read_bytes())
        return genesis["protocolParams"][key] if era == "shelley" else genesis[key]

    def key_pair(self, stem, *group):
        self.cli("conway", *group, "key-gen", "--verification-key-file", f"{stem}.vkey",
                 "--signing-key-file", f"{stem}.skey")

    def certificate(self, out, *command):
        self.cli("conway", *command, "--out-file", out)
        return out

    def registration(self, stem):
        return self.certificate(f"{stem}-reg.cert", "stake-address", "registration-certificate",
                                "--stake-verification-key-file", f"{stem}-stake.vkey",
                                "--key-reg-deposit-amt",
                                self.genesis_value("shelley", "keyDeposit"))

    def prepare_wallets(self):
        """Keys and certificates of the transactions; none needs a node."""
        folder = self.run / "fork"
        folder.mkdir()
        server = http.server.ThreadingHTTPServer(("127.0.0.1", ANCHOR_PORT), Anchor)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        anchor = self.cli("hash", "anchor-data", "--text", ANCHOR.decode()).strip()
        net = ["--testnet-magic", self.args.magic]
        # The info action returns its deposit to a credential of the common chain: cardano-cli
        # requires it to be registered before the proposal.
        proposer = folder / "proposer"
        self.key_pair(f"{proposer}-stake", "stake-address")
        self.proposer = {"certificate": self.registration(proposer),
                         "signer": f"{proposer}-stake.skey"}
        self.stake_addresses["common"] = self.stake_address(proposer)
        pools = {self.pools[pool]: pool for pool in self.pools}
        for side, names in (("near", self.near), ("far", self.far)):
            stem = folder / side
            self.key_pair(stem, "address")
            self.key_pair(f"{stem}-stake", "stake-address")
            address = self.cli("conway", "address", "build", "--payment-verification-key-file",
                               f"{stem}.vkey", "--stake-verification-key-file",
                               f"{stem}-stake.vkey", *net).strip()
            stake = self.cli("conway", "stake-address", "key-hash",
                             "--stake-verification-key-file", f"{stem}-stake.vkey").strip()
            # Each side delegates to, and re-registers, a pool of its own producers.
            keys = self.run / f"testnet/pools-keys/pool{self.producers.index(names[0]) + 1}"
            margin = "0.02" if side == "near" else "0.03"
            certificates = [
                self.registration(stem),
                self.certificate(f"{stem}-deleg.cert", "stake-address",
                                 "stake-delegation-certificate", "--stake-verification-key-file",
                                 f"{stem}-stake.vkey", "--stake-pool-id", pools[names[0]]),
                self.certificate(
                    f"{stem}-pool.cert", "stake-pool", "registration-certificate",
                    "--cold-verification-key-file", keys / "cold.vkey",
                    "--vrf-verification-key-file", keys / "vrf.vkey", "--pool-pledge", 0,
                    "--pool-cost", 0, "--pool-margin", margin,
                    "--pool-reward-account-verification-key-file", keys / "staking-reward.vkey",
                    "--pool-owner-stake-verification-key-file", keys / "staking-reward.vkey",
                    *net)]
            signers = [f"{stem}-stake.skey", keys / "cold.skey", keys / "staking-reward.skey"]
            extra = []
            if side == "near":
                extra = ["--proposal-file", self.certificate(
                    f"{stem}-info.action", "governance", "action", "create-info", "--testnet",
                    "--governance-action-deposit",
                    self.genesis_value("conway", "govActionDeposit"),
                    "--deposit-return-stake-verification-key-file", f"{proposer}-stake.vkey",
                    "--anchor-url", f"http://127.0.0.1:{ANCHOR_PORT}/info",
                    "--anchor-data-hash", anchor)]
            else:
                self.key_pair(f"{stem}-drep", "governance", "drep")
                certificates += [
                    self.certificate(
                        f"{stem}-drep.cert", "governance", "drep", "registration-certificate",
                        "--drep-verification-key-file", f"{stem}-drep.vkey",
                        "--key-reg-deposit-amt", self.genesis_value("conway", "dRepDeposit")),
                    self.certificate(
                        f"{stem}-vote.cert", "stake-address", "vote-delegation-certificate",
                        "--stake-verification-key-file", f"{stem}-stake.vkey",
                        "--drep-verification-key-file", f"{stem}-drep.vkey")]
                signers.append(f"{stem}-drep.skey")
            self.stake_addresses[side] = self.stake_address(stem)
            self.wallets[side] = {
                "address": address, "stake": stake, "certificates": certificates,
                "signers": signers, "extra": extra, "pool": pools[names[0]],
                "margin": "1/50" if side == "near" else "3/100"}

    def stake_address(self, stem):
        return self.cli("conway", "stake-address", "build", "--stake-verification-key-file",
                        f"{stem}-stake.vkey", "--testnet-magic", self.args.magic).strip()

    def stake_info(self, name):
        """stake-address-info of every stake credential of the run, asked of `name`: the
        registration, deposit, delegations and rewards, empty for an unknown one."""
        return {label: json.loads(self.cli(
            "conway", "query", "stake-address-info", "--address", address, "--socket-path",
            self.socket(name), "--testnet-magic", self.args.magic))
            for label, address in self.stake_addresses.items()}

    def stock_end(self, label, name):
        """What the stock node `name` holds at the end of the `label` branch: nonces, stake,
        ledger figures and the stake certificates of the run."""
        document = probes.documents(
            self.cli_bin, {label: self.socket(name)}, self.args.magic,
            self.config / "control.json", self.proof / "end-of-branch")[label][0]
        self.ends[label] = document
        return {**ledger_summary(document), "stake_certificates": self.stake_info(name)}

    def build(self, name, outputs, certificates, signers, extra=()):
        """A signed transaction that spends the largest output of the genesis key, built on the
        control's tip: (file, id)."""
        keys = self.run / "testnet/utxo-keys/utxo1"
        stem, net = self.run / "fork" / name, ["--testnet-magic", self.args.magic]
        sender = self.cli("conway", "address", "build", "--payment-verification-key-file",
                          keys / "utxo.vkey", *net).strip()
        control = ["--socket-path", self.socket("control"), *net]
        funds = json.loads(self.cli("conway", "query", "utxo", "--address", sender,
                                    "--output-json", *control))
        source = max(funds, key=lambda point: funds[point]["value"]["lovelace"])
        signers = [keys / "utxo.skey", *signers]
        self.cli("conway", "transaction", "build", *control, "--tx-in", source,
                 *[a for out in outputs for a in ("--tx-out", out)], "--change-address", sender,
                 *[a for c in certificates for a in ("--certificate-file", c)], *extra,
                 "--witness-override", len(signers), "--out-file", f"{stem}.body")
        self.cli("conway", "transaction", "sign", "--tx-body-file", f"{stem}.body",
                 *[a for k in signers for a in ("--signing-key-file", k)], *net,
                 "--out-file", f"{stem}.tx")
        txid = self.cli("conway", "transaction", "txid", "--tx-file", f"{stem}.tx",
                        "--output-text").strip()
        return f"{stem}.tx", json.loads(txid)["txhash"] if txid.startswith("{") else txid

    def submit(self, path, names):
        for name in names:
            result = subprocess.run(
                [self.cli_bin, "conway", "transaction", "submit", "--tx-file", path,
                 "--socket-path", self.socket(name), "--testnet-magic", str(self.args.magic)],
                capture_output=True, text=True, timeout=60)
            if result.returncode:
                self.log(f"{name} refused {Path(path).name}: {result.stderr[-600:]}")

    def register_proposer(self):
        """A common-chain transaction, once Conway has begun and the producers ask the control
        for transactions (about 60 s after they connect)."""
        at = max(cluster.TX_AFTER, self.args.conway_epoch * self.args.epoch + 5)
        self.wait(lambda: time.time() - self.start >= at, at + 60)
        path, txid = self.build("proposer", [], [self.proposer["certificate"]],
                                [self.proposer["signer"]])
        self.submit(path, ["control"])

        def missing():
            return [n for n in (*self.producers, *RELAYS)
                    if not any(txid in block["txs"] for block in self.chain(n))]

        self.require("Marrow and every stock node adopt the block with the common "
                     "transaction's stake registration", self.wait(lambda: not missing(), 60),
                     {"missing on": missing()})

    def submit_branches(self):
        """Two transactions on the same output: the far side's to its producers, the near side's
        to its producers, the control and Marrow. Neither can follow the other across the cut."""
        built = {}
        for side, wallet in self.wallets.items():
            built[side], wallet["txid"] = self.build(
                side, [f"{wallet['address']}+{10**11}"], wallet["certificates"],
                wallet["signers"], wallet["extra"])
        self.submit(built["far"], self.far)
        self.submit(built["near"], [*self.near, "control", "relay"])
        self.log("submitted " + ", ".join(f"{s} {w['txid'][:16]}" for s, w in
                                          self.wallets.items()))

    def included(self, name, side):
        """Whether the chain of `name` holds the transaction of `side`."""
        return any(self.wallets[side]["txid"] in block["txs"] for block in self.chain(name))

    def present(self, documents, rows):
        """Which of the branch effects the ledger of `documents` and `rows` has."""
        found = {}
        for side, wallet in self.wallets.items():
            pool = documents["pools"][wallet["pool"]]
            found[side] = {
                "output": any(row[0] == wallet["txid"] for row in rows),
                "account": any(line.startswith(f"key:{wallet['stake']} ")
                               for line in documents["rows"]["accounts"]),
                "pool margin": wallet["margin"] in (pool["margin"], (pool["future"] or {}).get(
                    "margin"))}
        governance = documents["governance"]
        found["near"]["info action"] = governance["proposals"] > 0
        found["far"]["drep"] = governance["dreps"] > 0
        return found

    def only(self, label, documents, rows, side):
        found = self.present(documents, rows)
        other = "far" if side == "near" else "near"
        self.check(f"{label}: the ledger holds the effects of the {side} branch only",
                   all(found[side].values()) and not any(found[other].values()), found)
        return found

    # The comparisons

    def compare(self, label, point):
        """Marrow against the control at `point`, through every client interface."""
        self.log(f"compare {label} at slot {point[0]} {point[1].hex()[:16]}")
        result, magic = {"point": [point[0], point[1].hex()]}, self.args.magic
        result["matrix"], found = probes.compare_nodes(
            self.cli_bin, self.socket("control"), self.socket("relay"), magic,
            self.config / "control.json", point, self.proof / label)
        documents = {name: found[name][0] for name in RELAYS}
        result["ledger_checks"] = found["relay"][1]
        result["epoch"] = documents["control"]["epoch"]
        result["document_differences"] = probes.differences(documents["control"],
                                                            documents["relay"])[:20]
        rows = {name: probes.utxo_rows(self.socket(name), magic, point) for name in RELAYS}
        result["utxo_outputs"] = [len(rows[name]) for name in RELAYS]
        first = probes.point_of(self.chain("control")[0])
        blocks = {name: probes.chain_bytes(port, magic, first, point) for name, port in
                  (("control", CONTROL_PORT), ("relay", cluster.RELAY_PORT))}
        result["blocks"] = [len(blocks[name]) for name in RELAYS]
        certificates = {name: self.stake_info(name) for name in RELAYS}
        result["stake_certificates"] = certificates["relay"]
        self.results.setdefault("compared", {})[label] = result
        self.check(f"{label}: the stake certificates of the run are registered alike",
                   certificates["control"] == certificates["relay"]
                   and certificates["control"]["common"], certificates)
        totals = result["matrix"]["totals"]
        self.check(f"{label}: every client probe gets the control's bytes",
                   result["matrix"]["status"] == 0 and totals.get("match", 0) > 100,
                   result["matrix"])
        self.check(f"{label}: the ledger documents are equal",
                   not result["document_differences"], result["document_differences"])
        self.check(f"{label}: the UTxO sets are equal", rows["control"] == rows["relay"]
                   and rows["control"], result["utxo_outputs"])
        self.check(f"{label}: the served blocks are byte equal",
                   blocks["control"] == blocks["relay"] and blocks["control"], result["blocks"])
        return documents["relay"], rows["relay"]

    def hold(self, places):
        """Sessions on both relays that hold each of `places`, and what they answer now."""
        magic, accounts = self.args.magic, [(0, bytes.fromhex(w["stake"]))
                                            for w in self.wallets.values()]
        asked = probes.questions(
            lambda: probes.session(self.socket("control"), magic, places["old tip"]), accounts)
        missing = probes.refused(self.socket("relay"), magic, places["old tip"], asked)
        self.check("Marrow answers every era query on a held view", not missing, missing)
        asked = [question for question in asked if question[0] not in missing]
        for label, point in places.items():
            for name in RELAYS:
                held = probes.session(self.socket(name), magic, point)
                self.held[name, label] = held, asked, probes.answers(held, asked)
            differs = probes.different(*(self.held[name, label][2] for name in RELAYS))
            self.check(f"held {label}: Marrow answers as the control before the heal",
                       not differs, differs)
        self.results["held_questions"] = len(asked) + 1

    def check_held(self, when):
        found = {}
        for (name, label), (held, asked, before) in self.held.items():
            now = probes.answers(held, asked)
            found[name, label] = now
            changed = probes.different(before, now)
            self.check(f"held {label}: {name} answers {when} as before", not changed, changed)
        for label in {label for _, label in self.held}:
            differs = probes.different(*(found[name, label] for name in RELAYS))
            self.check(f"held {label}: Marrow answers {when} as the control", not differs, differs)

    def place_readers(self, chain, common):
        """Readers on both relays, and the hashes that each has seen so far."""
        places = {"awaiting at the old tip": len(chain), "idle at the old tip": len(chain),
                  "on the old branch": common + 2, "at the fork point": common,
                  "before the fork": common - 2}
        for name in RELAYS:
            for label, height in places.items():
                reader = probes.ChainReader(self.socket(name), self.args.magic)
                reader.seek(probes.point_of(chain[height - 1]))
                if label.startswith("awaiting"):
                    reply = reader.step(5)
                    self.require(f"the awaiting reader of {name} is at its tip",
                                 reply == ("await",), reply)
                self.readers[name, label] = reader, [b["hash"] for b in chain[:height]]

    def check_readers(self, winner, fork_point):
        """Each reader's events must lead from its position to the winner chain, with one roll
        back to the fork point where its position left the chain, and both relays must send
        the same events."""
        with ThreadPoolExecutor(len(self.readers)) as pool:
            events = dict(zip(self.readers, pool.map(
                lambda entry: entry[0].drain(quiet=1.5), self.readers.values())))
        for (name, label), (reader, seen) in self.readers.items():
            result = probes.apply_events(seen, events[name, label])
            self.check(f"reader {label}: {name} leads it to the winner chain", result == winner,
                       {"events": events[name, label][:8], "result": str(result)[-200:]})
            backs = [e for e in events[name, label] if e[0] == "back"]
            left = self.switching and label in ("awaiting at the old tip", "idle at the old tip",
                                                "on the old branch")
            expected = [("back", fork_point[0], fork_point[1].hex())] if left else []
            first = events[name, label][:1]
            self.check(f"reader {label}: {name} rolls back {'once, first,' if left else 'never'}",
                       backs == expected and (not left or first == expected), backs)
        labels = dict.fromkeys(label for _, label in self.readers)
        for label in labels:
            self.check(f"reader {label}: Marrow sends the control's events",
                       events["relay", label] == events["control", label],
                       {name: events[name, label][:12] for name in RELAYS})
        self.results["reader_events"] = {
            label: [[kind, slot, digest and digest[:16]] for kind, slot, digest in
                    events["relay", label]] for label in labels}

    def acquisition_points(self, places, winner):
        chain = {b["hash"]: probes.point_of(b) for b in self.chain("control")}
        fork = self.results["fork"]["common_blocks"]
        points = dict(places)
        points.update({"new tip": chain[winner[-1]], "first block of the winner": chain[
            winner[fork]], "height 3": chain[winner[2]],
            "unknown hash": [chain[winner[-1]][0], bytes(32)], "origin": []})
        return list(points.items())

    def check_acquisitions(self, label, points):
        found = {name: probes.acquisitions(self.socket(name), self.args.magic, points)
                 for name in RELAYS}
        differs = probes.different(found["control"], found["relay"])
        self.check(f"{label}: acquisitions answer as the control", not differs,
                   {n: [found["control"][n], found["relay"][n]] for n in differs})
        self.results.setdefault("acquisitions", {})[label] = found["relay"]

    def check_reacquisitions(self, points):
        for label in sorted({label for _, label in self.held}):
            found = {name: probes.reacquire(self.held[name, label][0], points)
                     for name in RELAYS}
            differs = probes.different(found["control"], found["relay"])
            self.check(f"held {label}: MsgReAcquire answers as the control", not differs,
                       {n: [found["control"][n], found["relay"][n]] for n in differs})

    def mempools(self):
        found = {}
        for name in RELAYS:
            info = json.loads(self.cli("conway", "query", "tx-mempool", "info", "--socket-path",
                                       self.socket(name), "--testnet-magic", self.args.magic))
            found[name] = info["numberOfTxs"]
        self.check("both mempools are empty", found == {"control": 0, "relay": 0}, found)

    # The scenario

    def leader_slots(self, which):
        """The slots that each producer leads in the current or the next epoch."""
        pools = {name: pool for pool, name in self.pools.items()}
        found = {}
        for i, name in enumerate(self.producers, 1):
            listed = self.cli(
                "conway", "query", "leadership-schedule", "--genesis",
                self.genesis["shelley"][0], "--stake-pool-id", pools[name],
                "--vrf-signing-key-file", self.run / f"testnet/pools-keys/pool{i}/vrf.skey",
                f"--{which}", "--output-json", "--socket-path", self.socket("control"),
                "--testnet-magic", self.args.magic)
            found[name] = [entry["slotNumber"] for entry in json.loads(listed)]
        return found

    def plan_cut(self):
        """(cut slot, spanned slot) from the leader schedule, so that the chain takes the
        scenario's shape: see shape_holds. A node cannot forecast beyond 3k/f slots, so it
        refuses a sparser other branch whatever k is (CandidateTooSparse). Waits for a later
        epoch when the current one gives a poor chance."""
        k, f, epoch = self.args.k, self.args.f, self.args.epoch
        odds = [1 - (1 - f) ** (len(side) / len(self.producers)) for side in (self.near, self.far)]
        chances = {}
        for fork_epoch in range(FORK_EPOCH, FORK_EPOCH + FORK_EPOCHS):
            end = (fork_epoch + 1) * epoch
            limit = end if self.args.span == "boundary" else end - round(4 * k / f)
            # The current epoch of the schedule query is that of the tip.
            self.wait(lambda: self.chain("control")[-1]["slot"] >= fork_epoch * epoch,
                      fork_epoch * epoch + 60 - (time.time() - self.start))
            slots = self.leader_slots("current")
            near = sorted({s for name in self.near for s in slots[name]})
            far = sorted({s for name in self.far for s in slots[name]})
            chance, cut = best_cut(near, far, odds, int(time.time() - self.start) + 5, end,
                                   self.depth, limit, round(3 * k / f))
            chances[fork_epoch] = round(chance, 2)
            last = fork_epoch == FORK_EPOCH + FORK_EPOCHS - 1
            if chance >= (0.3 if last else 0.75):
                self.results["schedule"] = {
                    "chances": chances, "cut": cut, "limit": limit,
                    "relays_side": [s for s in near if s > cut][:self.depth],
                    "other_side": [s for s in far if s > cut][:self.depth + 1]}
                return cut, limit
        self.shape("the leader schedule allows the scenario", False, chances)

    def diverge(self):
        self.register_proposer()
        for name in RELAYS:
            self.samplers[name] = probes.Sampler(self.socket(name), self.args.magic)
            self.samplers[name].start()
        stock, followers = [*self.producers, "control"], ["control", "relay", "reader"]
        nodes = [*stock, "relay", "reader"]

        def tips(names):
            return {name: self.tip(name) for name in names}

        cut, limit = self.plan_cut()
        self.shape("the stock nodes are in step before the cut", self.agreed(stock, limit=30),
                   tips(stock))
        self.require("Marrow and its reader follow the control before the cut",
                     self.agreed(followers, limit=30), tips(followers))
        self.wait(lambda: time.time() - self.start >= cut + 0.5
                  and len(set(tips(nodes).values())) == 1, cut + 30)
        before = self.chain("control")
        for name in self.far:
            for link in self.links[name]:
                link.rule = partitioned
        cut_at = round(time.time() - self.start, 1)
        self.log(f"cut {', '.join(self.far)} off the relays after block {len(before)}")
        self.submit_branches()

        def branches():
            near, far = self.chain("control"), self.chain(self.far[0])
            common = cluster.common_prefix(near, far)
            return common, near[common:], far[common:]

        self.shape("the relays' branch reaches the depth",
                   self.wait(lambda: len(branches()[1]) >= self.depth, 240), len(branches()[1]))
        self.mute(self.near)
        self.shape("the control is quiet", self.settle(["control"]), tips(["control"]))
        common, mine, _ = branches()
        self.shape(f"the relays' branch is exactly {self.depth} blocks and holds its "
                   "transaction", len(mine) == self.depth and self.included("control", "near"),
                   {"depth": len(mine), "included": self.included("control", "near")})
        self.require("Marrow and its reader hold the relays' branch",
                     self.agreed(followers, limit=30), tips(followers))
        def grown():
            other = branches()[2]
            return (len(other) > self.depth and other[-1]["slot"] >= limit
                    and self.included(self.far[0], "far"))

        self.shape("the other branch grows longer, past the spanned slot and with its "
                   "transaction", self.wait(grown, 240), len(branches()[2]))
        common, mine, other = branches()
        near, far = self.chain("control"), self.chain(self.far[0])
        self.shape("the branches fork after the cut and each holds only its transaction",
                   len(before) <= common + 1 and len(other) > len(mine) == self.depth
                   and not self.included("control", "far")
                   and not self.included(self.far[0], "near"),
                   {"before": len(before), "common": common, "depths": [len(mine), len(other)]})
        epochs = self.args.epoch

        def facts(blocks):
            return [{"slot": b["slot"], "epoch": b["slot"] // epochs, "hash": b["hash"][:16],
                     "producer": self.pools.get(b["issuer"], b["issuer"])} for b in blocks]

        self.results["fork"] = {
            "cut_at_slot": cut_at, "common_blocks": common,
            "fork_point": [near[common - 1]["slot"], near[common - 1]["hash"]],
            "relays_branch": facts(mine), "other_branch": facts(other)}
        slots = [b["slot"] for b in mine], [b["slot"] for b in other]
        self.shape(f"both branches reach past the {self.args.span} at slot {limit} and the "
                   "relays' branch starts before it",
                   near[common - 1]["slot"] < limit and slots[0][0] < limit <= slots[0][-1]
                   and limit <= slots[1][-1], slots)
        self.shape("the other branch could be adopted: more than --depth blocks within the "
                   "forecast range", len(slots[1]) > self.depth and slots[1][self.depth]
                   < near[common - 1]["slot"] + round(3 * self.args.k / self.args.f), slots)
        return near, far, common

    def other_end(self):
        """Stop the other branch's forging for the moment (well under 3k/f slots) and read what
        its stock node holds at its end; the chain that a switch must reach."""
        # Right after a block: the pause and the gap before it must stay within 3k/f slots.
        tip = self.tip(self.far[0])
        self.wait(lambda: self.tip(self.far[0]) != tip, 60)
        self.forging(self.far, False)
        self.shape("the other branch stops", self.settle(self.far, quiet=1.0))
        winner = self.chain(self.far[0])
        self.results["branch_ends"]["other"] = self.stock_end("other", self.far[0])
        return winner

    def heal(self):
        for name in self.far:
            for link in self.links[name]:
                link.deliver()
        self.log("healed")

    def switch_kill(self, chain, common):
        """Kill Marrow as soon as one of its readers hears of the switch, then compare what it
        recovers without a peer with the control at the same point."""
        reader, seen = self.readers["relay", "awaiting at the old tip"]
        winner = self.other_end()
        self.heal()
        event = None
        deadline = time.monotonic() + 30
        while event is None and time.monotonic() < deadline:
            event = reader.step(1)
            event = None if event == ("await",) else event
        killed = time.monotonic()
        self.require("Marrow tells a reader of the switch", event is not None and event[0] ==
                     "back", event)
        self.kill_relay(killed_at=killed)
        self.require("the control switches to the longer branch",
                     self.agreed(["control"], winner[-1]["hash"], limit=30), self.tip("control"))
        self.mute(self.far)
        self.forging(self.far, True)
        with probes.session(self.socket("relay"), self.args.magic, None) as client:
            client.send(probes.n2c.STATE_QUERY, [8])
            client.receive(probes.n2c.STATE_QUERY)
            slot, digest = probes.n2c.decode(client.query([3]))
        point = [slot, digest]
        old, new = [b["hash"] for b in chain], [b["hash"] for b in winner]
        self.results["switch_kill"] = {"recovered_slot": slot, "recovered": digest.hex(),
                                       "on": "winner" if digest.hex() in new[common:] else
                                       "old" if digest.hex() in old[common:] else "common"}
        self.check("Marrow recovers a block of the winner branch", digest.hex() in new[common:],
                   self.results["switch_kill"])
        asked = probes.questions(lambda: probes.session(self.socket("control"), self.args.magic,
                                                        point),
                                 [(0, bytes.fromhex(w["stake"])) for w in self.wallets.values()])
        missing = probes.refused(self.socket("relay"), self.args.magic, point, asked)
        self.check("Marrow answers every era query at the recovered point", not missing, missing)
        asked = [question for question in asked if question[0] not in missing]
        found = {}
        for name in RELAYS:
            with probes.session(self.socket(name), self.args.magic, point) as held:
                found[name] = probes.answers(held, asked)
        differs = probes.different(found["control"], found["relay"])
        self.results["switch_kill"]["questions"] = len(asked)
        self.check("recovered: Marrow answers every query at its point as the control",
                   not differs, differs)
        blocks = {name: probes.chain_bytes(port, self.args.magic,
                                           probes.point_of(self.chain("control")[0]), point)
                  for name, port in (("control", CONTROL_PORT), ("relay", cluster.RELAY_PORT))}
        self.check("recovered: the served blocks are byte equal",
                   blocks["control"] == blocks["relay"] and blocks["control"])

    def kill_relay(self, killed_at=None):
        """SIGKILL, no peer at all, and a restart from the database alone."""
        if "reader" in self.nodes:
            self.stop_node("reader")
        relay = self.nodes.pop("relay")
        relay.process.kill()
        status = relay.process.wait()
        killed_at = killed_at or time.monotonic()
        links = self.relay_links()
        for link in links:
            link.down()
        refused = sum(link.refused for link in links)
        relay.log.rename(relay.folder / "node-before-kill.log")
        relay.start()
        self.nodes["relay"] = relay
        self.listening("relay", cluster.RELAY_PORT)

        def serves():
            try:
                with probes.session(self.socket("relay"), self.args.magic, None):
                    return True
            except (OSError, probes.utxo.Bad):
                return False

        self.require("Marrow serves again after SIGKILL", self.wait(serves, 120))
        served_after = round(time.monotonic() - killed_at, 2)
        self.pause(3)
        self.check("Marrow recovers with no peer", not any(link.live for link in links))
        self.results["recovery"] = {
            "exit_status": status,
            "serving_after_s": served_after,
            "peer_attempts_refused": sum(link.refused for link in links) - refused}

    def switch(self, chain, common, places):
        """Heal, and check the switch or the refusal and every client view of it. Returns the
        chain that both relays must hold."""
        winner = self.other_end()
        if not self.switching:
            winner = chain
        hashes = [b["hash"] for b in winner]
        fork_point = self.results["fork"]["fork_point"]
        fork_point = fork_point[0], bytes.fromhex(fork_point[1])
        rollbacks = {n: len(self.observers[n].rollbacks) for n in (*RELAYS, "reader")}
        healed = time.monotonic()

        def held():  # announcements that the far side tried to send to each relay
            return {name: {relay: sum(link.held for link in self.links[name][at:at + 2])
                           for relay, at in (("relay", 0), ("control", 2))} for name in self.far}

        held_back = held()
        logs = {name: self.nodes[name].log.stat().st_size for name in RELAYS}
        self.heal()
        if self.switching:
            times = {}

            def switched():
                for name in RELAYS:
                    if name not in times and self.tip(name) == hashes[-1]:
                        times[name] = round(time.monotonic() - healed, 2)
                return len(times) == 2

            self.require("Marrow and the control switch to the longer branch",
                         self.wait(switched, 30), {"tips": [self.tip(n) for n in RELAYS]})
            self.mute(self.far)
            self.forging(self.far, True)
            self.require("the switch settles", self.settle([*RELAYS, "reader"]))
            self.results["switch_seconds"] = times
        else:
            self.forging(self.far, True)
            self.pause(20)
            self.check("Marrow and the control keep their branch beyond k",
                       all(self.tip(n) == hashes[-1] for n in RELAYS),
                       {n: self.tip(n) for n in RELAYS})
            offered = {b["hash"] for b in self.chain(self.far[0])[common:]}
            self.check("no block of the other branch was ever adopted", not any(
                offered & self.ever_adopted(n) for n in (*RELAYS, "reader")))
        self.results["heal"] = {
            "announcements_held_until_heal": held_back,
            "reconnections_after_heal": {
                name: [sum(t > healed for t in link.opened) for link in self.links[name]]
                for name in self.far},
            "log": {name: self.log_since(name, logs[name]) for name in RELAYS}}
        self.shape("the other branch was announced to Marrow and the control",
                   all(all(found.values()) for found in held_back.values()), held_back)
        for name in (*RELAYS, "reader"):
            new = self.observers[name].rollbacks[rollbacks[name]:]
            self.check(f"{name} rolls back {'the depth once' if self.switching else 'never'}",
                       new == ([self.depth] if self.switching else []), new)
        self.check_readers(hashes, fork_point)
        self.check_held("after the heal")
        points = self.acquisition_points(places, hashes)
        self.check_acquisitions("after the heal", points)
        self.check_reacquisitions(points)
        self.mempools()
        return winner

    def later(self, chain, far, common):
        """Two epochs on, when the rewards of the blocks of the fork's epoch are paid: the peers
        back, the announcements delivered, and both relays held again at one point."""
        for link in self.relay_links():
            link.up()
        if "reader" not in self.nodes:
            self.nodes["reader"] = node = cluster.Node(
                "reader", self.run / "reader", self.reader_argv, self.reader_env)
            node.start()
        self.unmute(self.producers)
        epochs = self.args.epoch
        last = max(b["slot"] for b in (*chain, *far))
        target = max((last // epochs + 2) * epochs + 10, int(time.time() - self.start) + 20)
        self.wait(lambda: time.time() - self.start >= target, 600)
        self.mute(self.producers)
        names = [*RELAYS, "reader"]
        self.require("the relays are in step again",
                     self.settle(names) and self.agreed(names, limit=60),
                     {name: self.tip(name) for name in names})
        document, rows = self.compare("later", probes.point_of(self.chain("control")[-1]))
        self.only("later", document, rows, "far" if self.switching else "near")
        self.check("the later checkpoint is two epochs on",
                   document["epoch"] >= last // epochs + 2, document["epoch"])
        if not self.switching:
            offered = {b["hash"] for b in far[common:]}
            self.check("no block of the other branch was ever adopted later",
                       not offered & self.ever_adopted("relay"))
        self.results["rewards"] = {
            "epoch": document["epoch"], "pots": document["pots"],
            "accounts_with_rewards": sum(int(line.split()[1]) > 0
                                         for line in document["rows"]["accounts"])}
        self.check("rewards were paid to accounts",
                   self.results["rewards"]["accounts_with_rewards"] > 0)

    def drive(self):
        self.prepare_wallets()
        chain, far, common = self.diverge()
        self.results["branch_ends"] = {"relays": self.stock_end("relays", "control")}
        old_tip = probes.point_of(chain[-1])
        places = {"old tip": old_tip, "old branch block": probes.point_of(chain[common + 1]),
                  "fork point": probes.point_of(chain[common - 1]),
                  "block before the fork": probes.point_of(chain[common - 2])}
        if self.args.kill == "after":
            before, rows = self.compare("before", old_tip)
            self.only("before", before, rows, "near")
        # The oldest block that can be acquired is the immutable tip, k blocks back: the fork
        # point when the depth is k, a block of the old branch beyond it.
        self.hold({"old tip": old_tip, "old branch block": places["old branch block"],
                   "oldest held block": probes.point_of(chain[-1 - self.args.k])})
        self.place_readers(chain, common)
        if self.args.kill == "switch":
            self.switch_kill(chain, common)
        else:
            winner = self.switch(chain, common, places)
            tip = probes.point_of(winner[-1])
            after, rows = self.compare("after", tip)
            self.only("after", after, rows, "far" if self.switching else "near")
            stock = self.ends["other" if self.switching else "relays"]
            self.check("after: Marrow's ledger is the stock ledger at the end of the winner "
                       "branch", not probes.differences(stock, after),
                       probes.differences(stock, after)[:20])
            if self.switching:
                changed = probes.differences(before, after)
                self.results["changed_by_switch"] = sorted({path.split(".")[0]
                                                            for path in changed})
                self.check("the switch changes the ledger, stake, nonces and rewards state",
                           {"pots", "nonces", "accounts", "blocks", "snapshots"} <=
                           set(self.results["changed_by_switch"]), changed[:40])
            else:
                self.check("the refused branch changes nothing", before == after,
                           probes.differences(before, after)[:20])
            for held, _, _ in self.held.values():
                held.socket.close()
            for reader, _ in self.readers.values():
                reader.close()
            # Marrow restarts with no peer: it must hold the branch that it committed.
            self.kill_relay()
            recovered, _ = self.compare("recovered", tip)
            self.check("recovered: the ledger is that before the kill", recovered == after,
                       probes.differences(after, recovered)[:20])
            self.check_acquisitions("recovered", self.acquisition_points(
                places, [b["hash"] for b in winner]))
        self.later(chain, far, common)
        for sampler in self.samplers.values():
            sampler.stop()
        agreement = probes.agreement(self.samplers["relay"], self.samplers["control"])
        self.results["sampler"] = agreement
        self.check("every point both showed is answered alike, and no point two ways",
                   not agreement["different_points"] and not agreement["torn"]
                   and agreement["common_points"] >= 3, agreement)

    def log_since(self, name, offset):
        with open(self.nodes[name].log, "rb") as log:
            log.seek(offset)
            lines = log.read().decode(errors="replace").splitlines()
        words = ("forktoodeep", "past", "rolled back", "intersect", "disconnect", "refus",
                 "warn", "error", "invalid")
        return [line[:300] for line in lines if any(w in line.lower() for w in words)][:8]

    def marrow_warnings(self):
        """Marrow's distinct warnings and errors, before and after a restart."""
        found = {}
        for log in sorted(self.run.glob("relay/node*.log")):
            for line in log.read_text(errors="replace").splitlines():
                if line.startswith(("marrow warn", "marrow error")):
                    found[line[:300]] = found.get(line[:300], 0) + 1
        return dict(list(found.items())[:12])

    def execute(self):
        self.make_genesis()
        self.prepare_marrow()
        self.plan()
        self.proof.mkdir()
        self.write_manifest()
        self.results["marrow"] = {"sha256": reference.sha256(self.marrow_bin),
                                  "check-config": self.check_config()["pass"]}
        self.reader_argv, self.reader_env = self.nodes["reader"].argv, self.nodes["reader"].env
        self.nodes["relay"].start()
        self.listening("relay", cluster.RELAY_PORT)
        for name, node in self.nodes.items():
            if name != "relay":
                node.start()
        self.observe()
        self.log(f"{', '.join(self.nodes)} started")
        self.drive()

    def close(self):
        for sampler in self.samplers.values():
            sampler.stopping.set()
        super().close()

    def keep(self, target, report):
        super().keep(target, report)
        for path in self.proof.glob("*"):
            shutil.copyfile(path, target / path.name)
        for path in self.run.glob("*/node-before-kill.log"):
            shutil.copyfile(path, target / f"{path.parent.name}-before-kill.log")


def isolation():
    """What the private namespaces can reach: loopback only, no route."""
    routes = Path("/proc/net/route").read_text().splitlines()[1:]
    return {"interfaces": [name for _, name in socket.if_nameindex()], "routes": len(routes),
            "pid_1": Path("/proc/1/cmdline").read_bytes().split(b"\0")[0].decode()}


def scenario_name(depth, order, span, kill):
    return f"{depth}-{order}-{span}" + ("-switchkill" if kill == "switch" else "")


def inside(args, run, kind=Fork):
    """One scenario in the private namespaces, run by `kind`: Fork or an extension of it."""
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.mount(b"tmpfs", os.fsencode(run), b"tmpfs", 0, b"mode=700,size=4g"):
        raise cluster.Failure(f"cannot mount a tmpfs: {os.strerror(ctypes.get_errno())}")
    libc.prctl(47, 4, 0, 0, 0)  # PR_CAP_AMBIENT_CLEAR_ALL: the nodes get no capabilities
    os.umask(0o077)
    name = scenario_name(args.depth, args.order, args.span, args.kill)
    network = argparse.Namespace(
        name=name, producers=3, relay="marrow", marrow=args.marrow, scenario="forkproof",
        seconds=0, k=args.k, f=args.f, epoch=args.epoch, conway_epoch=args.conway_epoch,
        magic=args.magic,
        delay=args.delay, depth=args.depth, order=args.order, span=args.span, kill=args.kill,
        tx=False, keep=args.keep)
    proof = kind(network, run, *cluster.pinned_inputs())
    header = {"scenario": name, "k": args.k, "depth": proof.depth, "f": args.f,
              "epoch_slots": args.epoch, "conway_epoch": args.conway_epoch, "magic": args.magic,
              "node": f"cardano-node {cluster.NODE_RELEASE}", "isolation": isolation()}
    report, status = {}, 125
    try:
        proof.execute()
        status = 0 if all(proof.checks.values()) else 1
    except Inconclusive as error:
        status = 2
        report["inconclusive"] = str(error)
    except Stopped:
        status = 1
    except cluster.NodeExit as error:
        proof.log(str(error))
        proof.log_tails()
        if error.name == "relay":
            proof.checks["marrow stays up"], status = False, 1
            report["relay_log"] = proof.nodes["relay"].log.read_text(errors="replace")[-4000:]
    except cluster.Stop as stop:
        status = 128 + stop.signum
    except Exception as error:  # a harness failure still reports what it saw
        proof.log(f"failed: {traceback.format_exc()}")
        proof.log_tails()
        report["error"] = f"{type(error).__name__}: {error}"
    finally:
        for signum in cluster.SIGNALS:
            signal.signal(signum, signal.SIG_IGN)
        proof.close()
        report["marrow_warnings"] = proof.marrow_warnings()
    report = {"harness": header, **proof.results, "checks": proof.checks, **report,
              "pass": status == 0}
    if args.keep and proof.config.is_dir():
        proof.keep(args.keep.resolve() / name, report)
    print(json.dumps(report, indent=1, default=str), flush=True)
    return status


def scenarios():
    """Every depth, order and span, and a kill during the switch."""
    found = [(depth, order, span, "after") for depth in ("k", "k+1")
             for order in SIDES for span in ("boundary", "window")]
    return [*found, ("k", "minority", "boundary", "switch")]


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--marrow", type=Path, required=True,
                        help="marrow binary or release prefix")
    parser.add_argument("--depth", default="k", help="relays' branch length: k, k+1 or N")
    parser.add_argument("--order", choices=sorted(SIDES), default="minority")
    parser.add_argument("--span", choices=("boundary", "window"), default="boundary")
    parser.add_argument("--kill", choices=("after", "switch"), default="after")
    parser.add_argument("--all", action="store_true", help="run every scenario")
    parser.add_argument("--only", help="with --all: scenario names, comma separated")
    parser.add_argument("--jobs", type=int, default=3, help="with --all: scenarios at a time")
    parser.add_argument("--retries", type=int, default=2,
                        help="with --all: new chains for an inconclusive scenario")
    parser.add_argument("--k", type=int, default=5, help="security parameter")
    parser.add_argument("--f", type=float, default=0.5, help="active slots coefficient")
    parser.add_argument("--epoch", type=int, default=60, help="epoch length in slots")
    parser.add_argument("--conway-epoch", type=int, default=0,
                        help="first Conway epoch: 0 from genesis at protocol 10; 1 the config "
                        "hard fork of tools/cluster, which stays at protocol 8")
    parser.add_argument("--magic", type=int, default=4242)
    parser.add_argument("--delay", type=float, default=0.02, help="one-way delay of each link")
    parser.add_argument("--keep", type=Path, help="keep reports, documents and logs in DIR")
    args = parser.parse_args(argv)
    if args.magic in cluster.PUBLIC_MAGICS:
        parser.error("use a private network magic")
    if args.kill == "switch" and branch_depth(args.depth, args.k) > args.k:
        parser.error("--kill switch needs a switch: --depth up to k")
    args.marrow = args.marrow.resolve()
    return args


def run_one(argv, out):
    mount = tempfile.mkdtemp(prefix="marrow-forkproof.")
    env = {**os.environ, cluster.MOUNT_MARK: mount}
    process = subprocess.Popen([*cluster.UNSHARE, sys.executable, os.path.abspath(__file__),
                                *argv], env=env, stdout=out)
    return process, mount


def main(argv):
    args = parse_args(argv)
    if cluster.MOUNT_MARK in os.environ:
        return inside(args, Path(os.environ.pop(cluster.MOUNT_MARK)))
    cluster.pinned_inputs()  # fetches the inputs once, while there is still a network
    if subprocess.run([*cluster.UNSHARE, "true"]).returncode:
        cluster.log("cannot make private user, network, mount and pid namespaces")
        return 125
    wanted = [(args.depth, args.order, args.span, args.kill)]
    if args.all:
        only = args.only.split(",") if args.only else None
        wanted = [s for s in scenarios() if not only or scenario_name(*s) in only]
    common = ["--marrow", str(args.marrow), "--k", str(args.k), "--f", str(args.f), "--epoch",
              str(args.epoch), "--conway-epoch", str(args.conway_epoch), "--magic",
              str(args.magic), "--delay", str(args.delay)]
    if args.keep:
        common += ["--keep", str(args.keep.resolve())]
    pending = list(wanted)
    running, reports, statuses, inconclusive = {}, {}, {}, {}
    try:
        while pending or running:
            while pending and len(running) < max(1, args.jobs):
                depth, order, span, kill = scenario = pending.pop(0)
                out = tempfile.TemporaryFile("w+")
                process, mount = run_one([*common, "--depth", depth, "--order", order,
                                          "--span", span, "--kill", kill], out)
                running[scenario_name(*scenario)] = process, mount, out, scenario
                time.sleep(3)  # not every chain starts in the same second
            time.sleep(1)
            for name, (process, mount, out, scenario) in list(running.items()):
                if process.poll() is None:
                    continue
                del running[name]
                os.rmdir(mount)
                out.seek(0)
                statuses[name] = process.returncode
                try:
                    reports[name] = json.loads(out.read())
                except ValueError:
                    reports[name] = {"pass": False, "error": "no report"}
                cluster.log(f"{name}: status {process.returncode}")
                if process.returncode == 2 and len(inconclusive.get(name, ())) < args.retries:
                    inconclusive.setdefault(name, []).append(reports[name]["inconclusive"])
                    pending.append(scenario)
    finally:
        for process, mount, out, _ in running.values():
            process.kill()
            process.wait()
            os.rmdir(mount)
    status = max(statuses.values(), default=125)
    if not args.all:
        print(json.dumps(reports[scenario_name(*wanted[0])], indent=1))
        return status
    summary = {name: {"pass": report.get("pass"), "status": statuses[name],
                      "failed": [c for c, ok in report.get("checks", {}).items() if not ok],
                      "checks": len(report.get("checks", {})),
                      "inconclusive": report.get("inconclusive"), "error": report.get("error"),
                      "earlier_inconclusive": inconclusive.get(name, [])}
               for name, report in reports.items()}
    document = {"scenarios": summary, "pass": len(summary) == len(wanted)
                and all(s["pass"] for s in summary.values())}
    if args.keep:
        (args.keep.resolve() / "summary.json").write_text(json.dumps(document, indent=1) + "\n")
    print(json.dumps(document, indent=1))
    return 0 if document["pass"] else status or 1


if __name__ == "__main__":
    for signum in cluster.SIGNALS:
        signal.signal(signum, cluster.interrupt)
    try:
        sys.exit(main(sys.argv[1:]))
    except cluster.Stop as stop:
        sys.exit(128 + stop.signum)
