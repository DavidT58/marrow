#!/usr/bin/env python3
"""A Conway governance lifecycle on a private network, compared at named points (M4).

    vote_cycle.py [--marrow PATH] [--slot SECONDS] [--keep DIR]

The chain is new: genesis11.py's `cardano-cli conway genesis create-testnet-data` files (node
11.2.4: three pools, two DReps, three committee members, three delegators) inside private user,
network, mount and pid namespaces with loopback only; every key is disposable, on a tmpfs.
Only these genesis fields change: protocol version 10, every voting threshold 0.51, committee
threshold 2/3 with terms of 100 epochs, action lifetime 4 epochs, DRep activity 3 epochs, and
epochs of 150 slots (k = 5, f = 0.5).

One producer with every pool forges, a stock node follows it (the reference), and the target
follows the reference only, through a proxy: Marrow (--marrow, a binary or a release prefix) or
a second stock node, the control. The stock cardano-cli builds every transaction.
For each transaction submitted through the target, check its announcement, request and body
at both hops of TxSubmission2, as well as inclusion on the reference chain.

Epochs (a vote counts from the next boundary, ratification applies one boundary later):
  0  DReps (one registered here, one that never votes), vote delegations, also to
     AlwaysAbstain and AlwaysNoConfidence (pool reward accounts too), committee hot keys
  2  nine proposals of all seven types: parameter changes A, B (child of A) and C (sibling of
     A), a treasury withdrawal, a constitution, a committee update, info, a hard fork to
     protocol 11 and no confidence (child of the committee update); votes, one of them changed
  3  votes for the committee update and the constitution, through the target; a DRep update
     and a redelegation; SIGKILL and restart of the target; late in the epoch, the definite
     parameters of the next one
  4  A and the withdrawal are enacted and C pruned; the committee update delays the others
  5  the committee update is enacted; its new member authorizes a hot key; hard-fork votes
  6  the constitution is enacted
  7  protocol 11; B, info and no confidence expire; a DRep retires and a member resigns
  8  every deposit is returned. The producer stops: the cardano-cli queries of genesis11.py,
     every era query of matrix.py and the epoch documents of epoch.py on both nodes; SIGKILL of
     the target and a restart with no peer.

At each named point both nodes answer, at one point, the governance queries of
tools/state/gov_compare.py, the whole ledger state (DebugNewEpochState), the rewards and the
deposits, compared byte for byte. The report names what each point measured: a part that is
empty at a point is listed as empty, not as compared. Each point also has expectations of the
lifecycle, checked on the stock node alone: without them an equal answer proves nothing.

stdout: one JSON report. Exit status: 0 all checks pass, 1 the target fails a check, 2 the
stock chain did not take the planned shape (run again, or slower with --slot), 125 the lab
fails.
"""
import argparse
import contextlib
import ctypes
import http.server
import io
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from fractions import Fraction
from hashlib import blake2b
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / part)
                for part in ("cluster", "reference", "state", "clients", "forkproof", "txexercise")]
import cluster  # noqa: E402  the stock nodes, namespaces and signals
import genesis11  # noqa: E402  the CLI's genesis files and the full comparisons
import matrix  # noqa: E402  node-to-client sessions that hold a point
import n2c  # noqa: E402  tools/state/n2c.py
import peers  # noqa: E402
import reference  # noqa: E402
import gov_compare  # noqa: E402  the governance answers, field by field
import probes  # noqa: E402  tools/forkproof: differences of epoch documents
import forkproof  # noqa: E402  the anchor server and the isolation report
import tap  # noqa: E402  TxSubmission2, each direction of a duplex connection separately
import epoch  # noqa: E402  tools/state/epoch.py, imported by probes
import utxo  # noqa: E402

MAGIC = genesis11.MAGIC
RELEASE = genesis11.NODE_RELEASE
VERSION = gov_compare.version_of(RELEASE)
CONWAY = matrix.CONWAY
MOUNT_MARK = "MARROW_VOTE_CYCLE_RUN"  # inside the namespaces: the folder for the run's tmpfs
NODES = ("reference", "relay")  # the stock oracle and the target, under genesis11's names
PROXY_PORT = 4100
ANCHOR_URL = f"http://127.0.0.1:{forkproof.ANCHOR_PORT}"
EPOCH_SLOTS = 150
SETTLE = 5  # slots into an epoch before its actions
# Two stability windows (3k/f slots each) before the end of an epoch the next parameters are
# definite; from this slot of the epoch on.
SOLID = EPOCH_SLOTS - 50
RELAY_AGE = 70  # seconds: after this deadline require the relay path even if no pull was seen
WITHDRAWAL = 1_000_000_000
VOTERS = {"voter1": 3 * 10**12, "voter2": 5 * 10**11, "voter3": 5 * 10**11}  # their funds

# The ballots as (action, voter, vote). Stake that votes counts; other DReps and pools count
# as no, except AlwaysAbstain (and AlwaysNoConfidence for no confidence).
VOTES_2 = [
    *[("param-a", v, "yes") for v in ("drep1", "drep2", "drep3", "pool1", "pool2", "cc1", "cc2")],
    ("param-a", "pool3", "abstain"), ("param-a", "cc3", "no"),
    ("treasury", "drep1", "yes"), ("treasury", "drep2", "no"), ("treasury", "drep3", "abstain"),
    ("treasury", "cc1", "yes"), ("treasury", "cc2", "yes"),
    ("param-b", "drep1", "no"), ("param-c", "drep2", "yes"),
    ("info", "drep1", "yes"), ("info", "drep2", "no"), ("info", "cc1", "yes"),
    ("info", "pool1", "yes"),
    ("no-confidence", "drep1", "no"), ("no-confidence", "pool1", "no")]
VOTES_3 = [
    *[("committee", v, "yes") for v in ("drep1", "drep3", "pool1", "pool2", "pool3")],
    *[("constitution", v, "yes") for v in ("drep1", "drep2", "cc1", "cc2", "cc3")]]
VOTES_5 = [("hard-fork", v, "yes")
           for v in ("drep1", "drep2", "pool1", "pool2", "pool3", "cc1", "cc2", "cc3", "cc4")]
ALL = ("param-a", "param-b", "param-c", "treasury", "constitution", "committee", "info",
       "no-confidence", "hard-fork")
CHILDREN = ["param-b", "no-confidence"]  # of param-a and of the committee update


class Stopped(cluster.Failure):
    """A failure of the target after which the run cannot go on."""


def key_hash(path):
    """The hash of the verification key in a cardano-cli text envelope."""
    key = bytes.fromhex(json.loads(Path(path).read_bytes())["cborHex"])[2:]  # after 58 20
    return blake2b(key, digest_size=28).hexdigest()


def flagged(flag, values):
    return [part for value in values for part in (flag, value)]


def conway_rules(genesis):
    """Thresholds that votes must meet, a short lifetime and activity, finite terms."""
    genesis.update(govActionLifetime=4, dRepActivity=3)
    for name in ("dRepVotingThresholds", "poolVotingThresholds"):
        genesis[name] = dict.fromkeys(genesis[name], 0.51)
    genesis["committee"] = {"members": dict.fromkeys(genesis["committee"]["members"], 100),
                            "threshold": {"numerator": 2, "denominator": 3}}


class Lifecycle(genesis11.Lab):
    """genesis11's lab: the reference, and the target in the relay's position and name."""

    # Creating the scenario accounts on a shared host took up to 42 s.
    # A producer six seconds late on 200 ms slots can miss the chain.
    lead_seconds = 60

    def start_nodes(self):
        """Start the relay only after its private upstream accepts connections."""
        upstreams = [name for name in self.nodes if name != "relay"]
        for name in upstreams:
            self.nodes[name].start()
        # Stock listeners wait for slot zero. A proxy only waits five seconds
        # for its upstream, so an early dial can leave the relay in backoff.
        time.sleep(max(0, self.start - time.time()))
        for name in upstreams:
            self.listening(name, self.port(name))
        self.nodes["relay"].start()
        self.listening("relay", self.port("relay"))

    def __init__(self, args, run, stock, release):
        network = argparse.Namespace(marrow=args.marrow, blocks=0, magic=MAGIC,
                                     producers=genesis11.POOLS, conway_epoch=0, k=None, epoch=None)
        super().__init__(network, run, stock, release, None)
        self.slot, self.kept = args.slot, args.keep is not None
        self.checks = {}  # the target against the stock node
        self.expected = {}  # the stock chain took the planned shape
        self.points, self.transactions, self.restarts = {}, [], {}
        self.ids = {}  # proposal name: action id
        self.stem = {}  # key name: path of the key files without .vkey and .skey
        self.deposits, self.proxy = {}, None
        self.hops = {}

    def log(self, message):
        slot = max(0, (time.time() - self.start) / self.slot)
        print(f"vote_cycle: [{slot:.0f}] {message}", file=sys.stderr, flush=True)

    def check(self, name, ok, detail=None):
        """A check of the target."""
        self.checks[name] = bool(ok)
        if not ok:
            self.log(f"FAIL: {name}: {json.dumps(detail, default=str)[:900]}")
        return bool(ok)

    def expect(self, name, ok, detail=None):
        """A check of the stock chain alone: the scenario."""
        self.expected[name] = bool(ok)
        if not ok:
            self.log(f"not as planned: {name}: {json.dumps(detail, default=str)[:900]}")

    # The network

    def make_chain(self):
        self.generate("cli", {"epochLength": EPOCH_SLOTS, "securityParam": 5,
                              "activeSlotsCoeff": 0.5, "slotLength": self.slot}, None)
        self.edit_genesis("shelley", lambda genesis: genesis["protocolParams"].update(
            protocolVersion={"major": 10, "minor": 0}))
        self.edit_genesis("conway", conway_rules)
        shelley, conway = (json.loads(self.genesis[era][0].read_bytes())
                           for era in ("shelley", "conway"))
        self.deposits = {"stake": shelley["protocolParams"]["keyDeposit"],
                         "drep": conway["dRepDeposit"], "action": conway["govActionDeposit"]}

    def edit_genesis(self, era, change):
        path, _ = self.genesis[era]
        genesis = json.loads(path.read_bytes())
        change(genesis)
        path.write_text(json.dumps(genesis, indent=1) + "\n")
        self.genesis[era] = path, self.cli("hash", "genesis-file", "--genesis", path).strip()

    def plan(self):
        self.nodes = {}
        self.stock_node("producer", genesis11.PRODUCER_PORT, [],
                        ["--bulk-credentials-file", self.bulk])
        upstream = tap.Tap(0, genesis11.PRODUCER_PORT, "reference to producer")
        downstream = tap.Tap(0, genesis11.REFERENCE_PORT, "target to reference")
        self.hops = {"target": downstream, "reference": upstream}
        self.stock_node("reference", genesis11.REFERENCE_PORT, [upstream.server.getsockname()[1]])
        self.proxy = peers.Link(PROXY_PORT, downstream.server.getsockname()[1], 0.005)
        if not self.args.marrow:
            self.stock_node("relay", genesis11.TARGET_PORT, [PROXY_PORT])
            return
        config, topology = self.write_node("relay", [PROXY_PORT])
        argv = self.run_argv(self.marrow_bin, "relay", genesis11.TARGET_PORT, config, topology)
        self.nodes["relay"] = cluster.Node("relay", self.run / "relay", argv, self.marrow_env)

    def port(self, name):
        argv = self.nodes[name].argv
        return int(argv[argv.index("--port") + 1])

    def epoch_now(self):
        return self.tip("reference")[0][0] // EPOCH_SLOTS

    def reach(self, slot):
        """Wait until the reference chain has a block at `slot` or later."""
        def reached():
            tip = self.tip("reference")
            return tip and tip[0] and tip[0][0] >= slot

        limit = max(0, slot * self.slot - (time.time() - self.start)) + 60
        if not self.wait(reached, limit):
            raise cluster.Failure(f"the chain did not reach slot {slot}")

    def enter(self, epoch):
        """Wait for the first blocks of `epoch`; its actions start there."""
        self.reach(epoch * EPOCH_SLOTS + SETTLE)
        self.log(f"epoch {epoch}")
        self.expect(f"epoch {epoch}: the harness starts its actions in it",
                    self.epoch_now() == epoch, self.epoch_now())

    def done_in(self, epoch):
        self.expect(f"epoch {epoch}: the actions of the epoch ran in it",
                    self.epoch_now() == epoch, self.epoch_now())

    # Keys, certificates and transactions

    def vkey(self, name):
        return f"{self.stem[name]}.vkey"

    def skey(self, name):
        return f"{self.stem[name]}.skey"

    def hash(self, name):
        return key_hash(self.vkey(name))

    def new_key(self, name, *command, flags=("--verification-key-file", "--signing-key-file")):
        self.stem[name] = stem = self.run / "keys" / name
        self.cli("conway", *command, flags[0], f"{stem}.vkey", flags[1], f"{stem}.skey")

    def make_keys(self):
        """The CLI's genesis keys and new ones; the accounts that the comparisons read."""
        testnet = self.run / "testnet"
        for folder in ("keys", "files", "tx", "points"):
            (self.run / folder).mkdir()
        self.stem = {"utxo": testnet / "utxo-keys/utxo1/utxo"}
        for i in (1, 2):
            self.stem[f"drep{i}"] = testnet / f"drep-keys/drep{i}/drep"
        for i in (1, 2, 3):
            self.stem[f"cc{i}"] = testnet / f"cc-keys/cc{i}/cc.cold"
            self.stem[f"cc{i}-hot"] = testnet / f"cc-keys/cc{i}/cc.hot"
            self.stem[f"pool{i}"] = testnet / f"pools-keys/pool{i}/cold"
            self.stem[f"pool{i}-reward"] = testnet / f"pools-keys/pool{i}/staking-reward"
        for name in ("drep3", "sleeper"):
            self.new_key(name, "governance", "drep", "key-gen")
        self.new_key("cc4", "governance", "committee", "key-gen-cold",
                     flags=("--cold-verification-key-file", "--cold-signing-key-file"))
        self.new_key("cc4-hot", "governance", "committee", "key-gen-hot")
        for name in ("proposer", "payee", *VOTERS):
            self.new_key(name, "stake-address", "key-gen")
            self.accounts[name] = self.cli(
                "conway", "stake-address", "build", "--stake-verification-key-file",
                self.vkey(name), "--testnet-magic", MAGIC).strip(), self.hash(name)
        for name in VOTERS:
            self.new_key(f"{name}-pay", "address", "key-gen")

    def address(self, payment, stake=None):
        return self.cli("conway", "address", "build", "--payment-verification-key-file",
                        self.vkey(payment), *(["--stake-verification-key-file", self.vkey(stake)]
                                              if stake else []),
                        "--testnet-magic", MAGIC).strip()

    def certificate(self, name, *command):
        out = self.run / "files" / f"{name}.cert"
        self.cli("conway", *command, "--out-file", out)
        return out

    def registration(self, name):
        return self.certificate(f"{name}-stake", "stake-address", "registration-certificate",
                                "--stake-verification-key-file", self.vkey(name),
                                "--key-reg-deposit-amt", self.deposits["stake"])

    def delegation(self, name, drep):
        """A vote delegation of the stake key `name` to a DRep key or a predefined DRep."""
        target = [drep] if drep.startswith("--") else ["--drep-verification-key-file",
                                                       self.vkey(drep)]
        return self.certificate(f"{name}-votes-{drep.lstrip('-')}", "stake-address",
                                "vote-delegation-certificate", "--stake-verification-key-file",
                                self.vkey(name), *target)

    def drep_certificate(self, name, kind, *extra):
        return self.certificate(f"{name}-{kind}", "governance", "drep", f"{kind}-certificate",
                                "--drep-verification-key-file", self.vkey(name), *extra)

    def committee_certificate(self, name, kind, *extra):
        return self.certificate(f"{name}-{kind}", "governance", "committee",
                                f"create-{kind}-certificate", "--cold-verification-key-file",
                                self.vkey(name), *extra)

    def hot_key(self, name):
        return self.committee_certificate(name, "hot-key-authorization",
                                          "--hot-verification-key-file", self.vkey(f"{name}-hot"))

    def action_file(self, name):
        """The proposal file of `name`; its anchor URL names it on the chain."""
        command, previous, *flags = {
            "param-a": ("create-protocol-parameters-update", None, "--max-tx-size", 16385),
            "param-b": ("create-protocol-parameters-update", "param-a", "--max-value-size", 5001),
            "param-c": ("create-protocol-parameters-update", None,
                        "--max-block-header-size", 1101),
            "treasury": ("create-treasury-withdrawal", None,
                         "--funds-receiving-stake-verification-key-file", self.vkey("payee"),
                         "--transfer", WITHDRAWAL),
            "constitution": ("create-constitution", None, "--constitution-url",
                             f"{ANCHOR_URL}/constitution-text", "--constitution-hash",
                             self.anchor),
            "committee": ("update-committee", None, "--add-cc-cold-verification-key-file",
                          self.vkey("cc4"), "--epoch", 100, "--threshold", "0.6"),
            "info": ("create-info", None),
            "no-confidence": ("create-no-confidence", "committee"),
            "hard-fork": ("create-hardfork", None, "--protocol-major-version", 11,
                          "--protocol-minor-version", 0),
        }[name]
        if previous:
            tx, index = self.ids[previous].split("#")
            flags = ["--prev-governance-action-tx-id", tx, "--prev-governance-action-index",
                     index, *flags]
        out = self.run / "files" / f"{name}.action"
        self.cli("conway", "governance", "action", command, "--testnet",
                 "--governance-action-deposit", self.deposits["action"],
                 "--deposit-return-stake-verification-key-file", self.vkey("proposer"),
                 "--anchor-url", f"{ANCHOR_URL}/{name}", "--anchor-data-hash", self.anchor,
                 *flags, "--out-file", out)
        return out

    def vote_file(self, action, voter, vote):
        tx, index = self.ids[action].split("#")
        flag, key = (("--drep-verification-key-file", voter) if voter.startswith("drep") else
                     ("--cc-hot-verification-key-file", f"{voter}-hot") if voter.startswith("cc")
                     else ("--cold-verification-key-file", voter))
        out = self.run / "files" / f"{action}-{voter}-{vote}.vote"
        self.cli("conway", "governance", "vote", "create", f"--{vote}",
                 "--governance-action-tx-id", tx, "--governance-action-index", index, flag,
                 self.vkey(key), "--out-file", out)
        return out

    def vote(self, label, ballots, through="producer"):
        with ThreadPoolExecutor(8) as pool:
            files = list(pool.map(lambda ballot: self.vote_file(*ballot), ballots))
        signers = sorted({f"{v}-hot" if v.startswith("cc") else v for _, v, _ in ballots})
        self.transact(label, votes=files, signers=signers, through=through)

    def transact(self, label, outputs=(), certificates=(), votes=(), proposals=(), signers=(),
                 through="producer"):
        """A transaction from the genesis funds, built on the reference, submitted to the
        socket of `through` and waited for on the reference chain."""
        net = ["--testnet-magic", MAGIC]
        query = ["--socket-path", self.socket("reference"), *net]
        funder = self.address("utxo")
        funds = json.loads(self.cli("conway", "query", "utxo", "--address", funder,
                                    "--output-json", *query))
        source = max(funds, key=lambda point: funds[point]["value"]["lovelace"])
        signing = ["utxo", *signers]
        body, signed = self.run / f"tx/{label}.body", self.run / f"tx/{label}.signed"
        self.cli("conway", "transaction", "build", *query, "--tx-in", source,
                 *flagged("--tx-out", outputs), *flagged("--certificate-file", certificates),
                 *flagged("--vote-file", votes), *flagged("--proposal-file", proposals),
                 "--change-address", funder, "--witness-override", len(signing),
                 "--out-file", body)
        self.cli("conway", "transaction", "sign", "--tx-body-file", body,
                 *flagged("--signing-key-file", map(self.skey, signing)), *net,
                 "--out-file", signed)
        txid = self.cli("conway", "transaction", "txid", "--tx-file", signed,
                        "--output-text").strip()
        txid = json.loads(txid)["txhash"] if txid.startswith("{") else txid
        self.submit(label, signed, txid, through)

    def send(self, signed, name):
        result = subprocess.run(
            [self.cli_bin, "conway", "transaction", "submit", "--tx-file", signed,
             "--socket-path", self.socket(name), "--testnet-magic", str(MAGIC)],
            capture_output=True, text=True, timeout=60)
        return result.stderr.strip()[-2000:] if result.returncode else None

    def arrives(self, txid):
        """Whether the reference chain holds output 0 of `txid` within 20 s."""
        return bool(self.wait(lambda: json.loads(self.cli(
            "conway", "query", "utxo", "--tx-in", f"{txid}#0", "--output-json",
            "--socket-path", self.socket("reference"), "--testnet-magic", MAGIC)), 20))

    def relay_ready(self):
        """No pull from before a restart is evidence about the new connection."""
        if not self.proxy.opened:
            return False
        since = self.proxy.opened[-1]
        if time.monotonic() - since >= RELAY_AGE:
            return True
        return any(at >= since for at, _ in self.hops["target"].of(tap.REQUEST_IDS, False))

    def forwarded(self, txid, opened):
        """Which peer asked, and how far a transaction got before any direct submission."""
        def seen(records):
            return any(ident == txid for _, ident in records)

        return {name: {
            "asked_for_inventory": any(at >= (opened if name == "target" else 0)
                                       for at, _ in link.of(tap.REQUEST_IDS, False)),
            "announced": seen(link.announced()),
            "requested": seen(link.requested()),
            "delivered": seen(link.delivered()),
            "decoded": not link.failures,
        } for name, link in self.hops.items()}

    def submit(self, label, signed, txid, through):
        """Through the target, it must admit the transaction and pass it on upstream."""
        if through == "relay" and not self.relay_ready():
            through = "producer"  # the reference has not started pulling after a restart
        self.transactions.append({"label": label, "id": txid, "through": through,
                                  "epoch": self.epoch_now()})
        self.log(f"submit {label} {txid[:16]} through the {through}")
        opened = self.proxy.opened[-1] if through == "relay" else None
        refused = self.send(signed, through)
        if through == "relay":
            if self.check(f"{label}: the target admits the transaction", not refused, refused):
                included = self.arrives(txid)
                hops = self.forwarded(txid, opened)
                evidence = {"forwarding": hops, "included": included}
                self.transactions[-1].update(evidence)
                delivered = len(hops) == 2 and all(all(hop.values()) for hop in hops.values())
                if self.check(f"{label}: the target passes the transaction on",
                              included and delivered, evidence):
                    return
            refused = self.send(signed, "producer")  # refused if the target's copy got there
        if not self.arrives(txid):
            raise cluster.Failure(f"{label}: the transaction is not on the chain"
                                  + (f"; the producer refused it: {refused}" if refused else ""))

    # The comparisons

    def caught_up(self):
        """The point where the target holds the reference's tip."""
        def same():
            target = self.tip("relay")
            return target if target and target[0] and target == self.tip("reference") else None

        found = self.wait(same, 30)
        if not found:
            self.check("the target follows the reference chain", False,
                       {name: str(self.tip(name)) for name in NODES})
            raise Stopped("the target does not follow the reference chain")
        return list(found[0])

    def held(self, name, point):
        """(gov_compare's dump, the state bytes) of the node `name` at `point`."""
        path = self.socket(name)
        rewards, deposits = n2c.account_queries(
            [(0, bytes.fromhex(key)) for _, key in self.accounts.values()])
        with matrix.connect(path, MAGIC, VERSION, 60, point) as session:
            dump = gov_compare.capture(path, MAGIC, RELEASE, point, 60)
            state = {"new-epoch-state": session.result(CONWAY, n2c.NEW_EPOCH_STATE),
                     "rewards": session.result(CONWAY, rewards),
                     "deposits": session.result(CONWAY, deposits)}
        return dump, state

    def compare(self, label, point=None):
        """Compare both nodes at one point; the stock node's decoded governance state and
        reward balances there."""
        def answers(name):
            try:
                return self.held(name, at), None
            except (OSError, matrix.Failure, n2c.Bad) as error:
                return None, f"{type(error).__name__}: {error}"

        for attempt in range(3):
            at = point or self.caught_up()
            with ThreadPoolExecutor(2) as pool:
                (stock, stock_error), (target, target_error) = pool.map(answers, NODES)
            if not stock_error and not target_error and not stock[0]["refused"]:
                break
            why = stock_error or target_error or stock[0]["refused"]
            self.log(f"{label}: no answer at slot {at[0]}: {why}")
        if stock_error or stock[0]["refused"]:
            raise cluster.Failure(f"{label}: the stock node gives no answer: "
                                  f"{stock_error or stock[0]['refused']}")
        if not self.check(f"{label}: the target answers at the point", not target_error,
                          target_error):
            raise Stopped(f"{label}: the target does not answer")
        (stock_dump, stock_state), (target_dump, target_state) = stock, target
        if self.kept:
            for name, dump in (("reference", stock_dump), ("target", target_dump)):
                gov_compare.save(self.run / f"points/{label}-{name}.json", dump)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            status = gov_compare.compare(stock_dump, target_dump, 10)
        lines = output.getvalue().splitlines()
        self.check(f"{label}: the governance answers are the stock node's", status == 0,
                   [line for line in lines
                    if line.startswith(("different", "  ", "target refused"))])
        compared = {kind: genesis11.compare_bytes(stock_state[kind], target_state[kind])
                    for kind in stock_state}
        self.check(f"{label}: the ledger state, rewards and deposits are the stock node's",
                   all(entry["match"] for entry in compared.values()),
                   {kind: entry for kind, entry in compared.items() if not entry["match"]})
        decoded = gov_compare.decode(stock_dump)
        counts = gov_compare.measured(decoded)
        self.points[label] = {
            "epoch": at[0] // EPOCH_SLOTS, "slot": at[0], "hash": at[1].hex(),
            "governance": lines, "bytes": compared,
            "measured": {what: n for what, n in counts.items() if n},
            "empty": [what for what, n in counts.items() if not n],
            "not_asked": [query for query in gov_compare.QUERIES if query not in decoded]}
        _, balances = n2c.decode(stock_state["rewards"])
        return decoded, {name: balances.get((0, bytes.fromhex(key)))
                         for name, (_, key) in self.accounts.items()}

    def point(self, label, live=(), pending=(), expiring=(), delayed=False, returned=0, paid=0,
              more=lambda state: {}, at=None):
        """Compare at a named point, and check what the stock node holds there: the live
        proposals, those that the next boundary enacts or removes as expired, the delay flag,
        the returned deposits and the treasury withdrawal."""
        state, rewards = self.compare(label, at)
        names = {ident: name for name, ident in self.ids.items()}
        actions = state["govState"]["proposals"]["actions"]
        ratify = state["ratifyState"]
        for what, found, planned in (
                ("live proposals", actions, live),
                ("actions that the next boundary enacts", ratify["enacted"]["actions"], pending),
                ("actions that the next boundary removes", ratify["expired"], expiring)):
            self.expect(f"{label}: the {what}", set(found) == {self.ids[n] for n in planned},
                        sorted(names.get(i, i) for i in found))
        self.expect(f"{label}: the delay flag", ratify["delayed"] is delayed, ratify["delayed"])
        self.expect(f"{label}: the deposits of the removed proposals are returned",
                    (rewards["proposer"] or 0) == returned * self.deposits["action"],
                    rewards["proposer"])
        self.expect(f"{label}: the treasury withdrawal", (rewards["payee"] or 0) == paid,
                    rewards["payee"])
        for what, ok in more(state).items():
            self.expect(f"{label}: {what}", ok)

    # The lifecycle

    def drive(self):
        key = lambda name: f"key:{self.hash(name)}"  # noqa: E731  as gov_compare names them
        members = lambda state: state["committeeState"]["members"]  # noqa: E731

        def delegated(state, wanted):
            return all(state["delegatees"].get(key(name)) == drep for name, drep in wanted.items())

        def default_vote(state, pool):
            return state.get(f"defaultVote/{self.hash(pool)}")

        def voters(state, name, kind):
            return state["govState"]["proposals"]["actions"][self.ids[name]][kind]

        self.enter(0)
        self.point("genesis", more=lambda s: {
            "three committee members without hot keys": len(members(s)) == 3 and all(
                m["hot"] is None for m in members(s).values()),
            "two DReps with delegators": len(s["drepState"]) == 2 and all(
                d["delegators"] for d in s["drepState"].values())})
        self.setup()
        self.enter(1)
        self.point("setup", more=lambda s: {
            "three authorized hot keys": all(members(s)[key(f"cc{i}")]["hot"] == key(f"cc{i}-hot")
                                             for i in (1, 2, 3)),
            "four DReps": set(s["drepState"]) == {key(n) for n in
                                                  ("drep1", "drep2", "drep3", "sleeper")},
            "the new vote delegations": delegated(s, {
                "voter1": key("drep3"), "voter2": "abstain", "voter3": "noConfidence",
                "pool2-reward": "noConfidence", "pool3-reward": "abstain"}),
            "the default votes of the pools": [default_vote(s, f"pool{i}") for i in (1, 2, 3)]
                                              == ["no", "noConfidence", "abstain"]})
        self.enter(2)
        self.propose("propose", [n for n in ALL if n not in CHILDREN])
        self.propose("propose-children", CHILDREN)
        self.point("proposed", live=ALL, more=lambda s: {
            "no vote yet": not any(
                p[kind] for p in s["govState"]["proposals"]["actions"].values()
                for kind in ("committeeVotes", "drepVotes", "spoVotes"))})
        self.vote("votes-2", VOTES_2)
        self.vote("change-2", [("treasury", "drep2", "yes")])
        self.done_in(2)
        self.point("voted", live=ALL, more=lambda s: {
            "committee, DRep and SPO votes": all(
                voters(s, "param-a", kind)
                for kind in ("committeeVotes", "drepVotes", "spoVotes")),
            "the changed vote": voters(s, "treasury", "drepVotes")[key("drep2")] == "yes"})
        self.enter(3)
        ratified = {"live": ALL, "pending": ("param-a", "treasury")}
        self.point("ratified", **ratified)
        self.vote("votes-3", VOTES_3, through="relay")
        self.transact("update-3", certificates=[
            self.drep_certificate("drep3", "update", "--drep-metadata-url", f"{ANCHOR_URL}/drep3",
                                  "--drep-metadata-hash", self.anchor),
            self.delegation("voter2", "drep2")], signers=["drep3", "voter2"])
        self.restart("restart")
        self.point("restarted", **ratified, more=lambda s: {
            "the DRep anchor": (s["drepState"][key("drep3")]["anchor"] or {}).get("url")
                               == f"{ANCHOR_URL}/drep3",
            "the redelegation": delegated(s, {"voter2": key("drep2")})})
        self.reach(3 * EPOCH_SLOTS + SOLID)

        def next_parameters(state):
            future = state["govState"]["futurePParams"] or {}
            return {"the definite next parameters": future.get("definite", {}).get("maxTxSize")
                    == 16385,
                    "the next parameters of query 33": (state["futurePParams"] or {}).get(
                        "maxTxSize") == 16385}

        self.point("solid", **ratified, more=next_parameters)
        self.done_in(3)

        self.enter(4)
        after_4 = ("param-b", "constitution", "committee", "info", "no-confidence", "hard-fork")
        self.point("enacted", live=after_4, pending=("committee",), delayed=True, returned=3,
                   paid=WITHDRAWAL, more=lambda s: {
                       "the parameter change": s["govState"]["currentPParams"]["maxTxSize"]
                                               == 16385,
                       "the unchanged child parameter": s["govState"]["currentPParams"][
                           "maxValueSize"] == 5000})

        self.enter(5)
        after_5 = tuple(n for n in after_4 if n != "committee")
        committee = {"live": after_5, "pending": ("constitution",), "delayed": True,
                     "returned": 4, "paid": WITHDRAWAL}
        self.point("committee", **committee, more=lambda s: {
            "the new member": key("cc4") in members(s) and s["committeeState"]["threshold"]
                              == "3/5"})
        self.transact("authorize-5", certificates=[self.hot_key("cc4")], signers=["cc4"])
        self.vote("votes-5", VOTES_5)
        self.point("hard-fork-voted", **committee, more=lambda s: {
            "the new hot key": members(s)[key("cc4")]["hot"] == key("cc4-hot"),
            "four committee votes": len(voters(s, "hard-fork", "committeeVotes")) == 4})
        self.done_in(5)

        self.enter(6)
        after_6 = tuple(n for n in after_5 if n != "constitution")
        self.point("constitution", live=after_6, pending=("hard-fork",), delayed=True,
                   returned=5, paid=WITHDRAWAL, more=lambda s: {
                       "the new constitution": s["constitution"]["anchor"]["url"]
                                               == f"{ANCHOR_URL}/constitution-text"})

        self.enter(7)
        after_7 = tuple(n for n in after_6 if n != "hard-fork")
        forked = {"live": after_7, "expiring": after_7, "returned": 6, "paid": WITHDRAWAL}
        self.point("hard-fork", **forked, more=lambda s: {
            "protocol 11": s["govState"]["currentPParams"]["protocolVersion"] == [11, 0]})
        self.transact("retire-7", certificates=[
            self.drep_certificate("drep3", "retirement", "--deposit-amt", self.deposits["drep"]),
            self.committee_certificate("cc3", "cold-key-resignation")],
            signers=["drep3", "cc3"], through="relay")

        def retired(state):
            return {"the retired DRep": key("drep3") not in state["drepState"]
                    and key("voter1") not in state["delegatees"],
                    "the resignation": isinstance(members(state)[key("cc3")]["hot"], dict)}

        self.point("retired", **forked, more=retired)
        self.done_in(7)

        self.enter(8)
        final = {"returned": 9, "paid": WITHDRAWAL, "more": lambda s: {
            **retired(s), "the DRep that never voted is inactive":
                s["drepState"][key("sleeper")]["expiry"] < s["committeeState"]["epoch"]}}
        self.point("expired", **final)
        self.finish(final)

    def setup(self):
        self.transact("fund", outputs=[f"{self.address(f'{name}-pay', name)}+{amount}"
                                       for name, amount in VOTERS.items()])
        certificates, signers = [], []
        for name in ("proposer", "payee", *VOTERS, "pool2-reward", "pool3-reward"):
            if name.startswith("pool") and json.loads(self.cli(
                    "conway", "query", "stake-address-info", "--address",
                    self.accounts[name][0], "--socket-path", self.socket("reference"),
                    "--testnet-magic", MAGIC)):
                continue  # already registered at genesis
            certificates.append(self.registration(name))
            signers.append(name)
        for name in ("drep3", "sleeper"):
            certificates.append(self.drep_certificate(
                name, "registration", "--key-reg-deposit-amt", self.deposits["drep"]))
            signers.append(name)
        certificates += [self.delegation("voter1", "drep3"),
                         self.delegation("voter2", "--always-abstain"),
                         self.delegation("voter3", "--always-no-confidence"),
                         self.delegation("pool2-reward", "--always-no-confidence"),
                         self.delegation("pool3-reward", "--always-abstain")]
        signers += [name for name in ("pool2-reward", "pool3-reward") if name not in signers]
        self.transact("register", certificates=certificates, signers=signers)
        self.transact("authorize-0", certificates=[self.hot_key(f"cc{i}") for i in (1, 2, 3)],
                      signers=["cc1", "cc2", "cc3"])

    def propose(self, label, names):
        """Submit the actions `names` in one transaction and record their ids. A parent is on
        the chain before its child."""
        with ThreadPoolExecutor(8) as pool:
            files = list(pool.map(self.action_file, names))
        self.transact(label, proposals=files)
        tip = list(self.tip("reference")[0])
        state = gov_compare.decode(gov_compare.capture(
            self.socket("reference"), MAGIC, RELEASE, tip, 60))
        found = state["govState"]["proposals"]["actions"]
        self.ids.update({entry["anchor"]["url"].rsplit("/", 1)[1]: ident
                         for ident, entry in found.items()})
        if missing := [n for n in names if n not in self.ids]:
            raise cluster.Failure(f"{label}: the chain has no proposal of {missing}")

    def restart(self, label, peerless=False):
        """SIGKILL the target and start it again from its database, without a peer when
        `peerless`."""
        node = self.nodes.pop("relay")
        before = self.tip("relay")
        if peerless:
            self.proxy.down()
        node.process.kill()
        status = node.process.wait()
        node.log.rename(node.folder / f"node-before-{label}.log")
        began = time.monotonic()
        node.start()
        self.nodes["relay"] = node
        self.listening("relay", genesis11.TARGET_PORT)
        after = self.wait(lambda: self.tip("relay"), 120)
        self.restarts[label] = {
            "peerless": peerless, "exit_status": status,
            "serving_after_s": round(time.monotonic() - began, 2),
            "tip_before": before and before[0] and [before[0][0], before[0][1].hex()],
            "tip_after": after and after[0] and [after[0][0], after[0][1].hex()]}
        self.log(f"{label}: restarted in {self.restarts[label]['serving_after_s']} s")
        if not self.check(f"{label}: the target serves its database again", after and after[0]):
            raise Stopped(f"{label}: the target does not serve after SIGKILL")
        if peerless:
            self.check(f"{label}: the target recovers the tip that it had without a peer",
                       after == before and not self.proxy.live,
                       {"before": str(before), "after": str(after)})

    def settled(self):
        """The tip that both nodes hold once the chain is quiet."""
        seen = []

        def quiet():
            time.sleep(0.3)
            seen.append((self.tip("reference"), self.tip("relay")))
            return (len(seen) >= 4 and seen[-1][0] and seen[-1][0] == seen[-1][1]
                    and len(set(seen[-4:])) == 1)

        if not self.wait(quiet, 60):
            self.check("the target holds the final tip", False, str(seen[-1]))
            raise Stopped("the target does not hold the final tip")
        return seen[-1][0][0]

    def documents(self):
        """{node: the epoch document of tools/state/epoch.py at its tip}, without epoch.py's
        own cross-checks: its supply check cannot hold on these chains (see finish)."""
        genesis = epoch.lab_genesis(self.config / "reference.json")
        found = {}
        for name in NODES:
            query = epoch.direct(utxo.node_query(argparse.Namespace(
                cli=str(self.cli_bin), socket=str(self.socket(name)), magic=MAGIC, timeout=120)),
                str(self.socket(name)), MAGIC, epoch.NETWORK_IDS["Testnet"])
            tip = utxo.lab_tip(query)
            answers = epoch.ask(query) | {
                "tip": tip, "network": "private", "mainnet": epoch.NETWORK_IDS["Testnet"],
                "supply": epoch.amount(genesis["maxLovelaceSupply"]),
                "window": 4 * epoch.amount(genesis["securityParam"])
                          / Fraction(genesis["activeSlotsCoeff"])}
            found[name] = epoch.project(answers, detail=True)[0]
        return found

    def unpaid_deposits(self):
        """The deposits of the stake credentials and DReps that the CLI's genesis registers: no
        lovelace pays them, so from the first boundary the pots hold that much over the supply."""
        shelley, conway = (json.loads(self.genesis[era][0].read_bytes())
                           for era in ("shelley", "conway"))
        dreps = conway["extraConfig"]["initialDReps"]["data"].values()
        return (len(shelley["extraConfig"]["stakeCredentials"]["data"]) * self.deposits["stake"]
                + sum(drep["deposit"] for drep in dreps))

    def finish(self, expected):
        """On a quiet chain: every query of both nodes, then a restart with no peer."""
        self.nodes.pop("producer").stop()
        point = self.settled()
        self.point("final", at=list(point), **expected)
        answered = {name: self.ask(name) for name in NODES}
        (stock, stock_state), (target, target_state) = answered["reference"], answered["relay"]
        differing = {}
        for _, label, _ in self.queries():
            found = genesis11.compare_answers(stock[label], target[label])
            if not found["match"]:
                differing[label] = found
        for _, label, _ in genesis11.STATE:
            found = genesis11.compare_bytes(stock_state[label], target_state[label])
            if not found["match"]:
                differing[label] = found
        self.check("final: every cardano-cli answer is the stock node's", not differing, differing)
        swept = self.sweep(point)
        self.check("final: every era query of matrix.py is the stock node's bytes",
                   swept["match"], swept)
        try:
            documents = self.documents()
        except utxo.Bad as error:
            self.check("final: the epoch documents of both nodes", False, str(error))
        else:
            differences = probes.differences(documents["reference"], documents["relay"])
            self.check("final: the epoch documents are equal", not differences, differences[:20])
            self.expect("final: lovelace is conserved, but for the genesis deposits",
                        documents["reference"]["pots"]["donation"] == -self.unpaid_deposits(),
                        documents["reference"]["pots"])
        self.restart("peerless", peerless=True)
        self.point("recovered", at=list(self.tip("relay")[0]), **expected)

    def execute(self):
        if self.args.marrow:
            self.prepare_marrow()
        self.make_chain()
        self.plan()
        self.make_keys()
        if self.args.marrow:
            self.write_manifest()
            checked = self.check_config()
            if not self.check("marrow check-config accepts the launch", checked["pass"], checked):
                raise Stopped("check-config")
        server = http.server.ThreadingHTTPServer(("127.0.0.1", forkproof.ANCHOR_PORT),
                                                 forkproof.Anchor)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.anchor = self.cli("hash", "anchor-data", "--text", forkproof.ANCHOR.decode()).strip()
        self.start_nodes()
        self.drive()
        counts = [set(point["measured"]) for point in self.points.values()]
        parts = set().union(*counts, *(point["empty"] for point in self.points.values()))
        self.expect("every part of the governance state is non-empty at some point",
                    parts <= set().union(*counts), sorted(parts - set().union(*counts)))
        self.expect("some transaction went through the target",
                    any(entry["through"] == "relay" for entry in self.transactions))

    def warnings(self):
        """The target's distinct warnings and errors, before and after its restarts."""
        found = {}
        for path in sorted(self.run.glob("relay/node*.log")):
            for line in path.read_text(errors="replace").splitlines():
                message = line.partition(" ")[2]  # after the time of the line
                if message.startswith(("marrow warn", "marrow error")):
                    found[message[:300]] = found.get(message[:300], 0) + 1
        return dict(list(found.items())[:12])

    def keep(self, target, report):
        super().keep(target, report)
        for path in self.run.glob("points/*"):
            shutil.copyfile(path, target / path.name)
        for path in self.run.glob("relay/node-before-*.log"):
            shutil.copyfile(path, target / f"relay-{path.name}")


def inside(args, run, lab_type):
    """Runs in the private namespaces."""
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.mount(b"tmpfs", os.fsencode(run), b"tmpfs", 0, b"mode=700,size=2g"):
        raise cluster.Failure(f"cannot mount a tmpfs: {os.strerror(ctypes.get_errno())}")
    libc.prctl(47, 4, 0, 0, 0)  # no ambient capabilities for the nodes and the CLI
    os.umask(0o077)  # the node refuses keys that others can read
    stock, release, _ = genesis11.pinned_inputs()
    lab = lab_type(args, run, stock, release)
    header = {"node": f"cardano-node {RELEASE}", "target": "marrow" if args.marrow else
              "stock (control)", "magic": MAGIC, "epoch_slots": EPOCH_SLOTS,
              "slot_seconds": args.slot, "isolation": forkproof.isolation()}
    if args.marrow:
        binary = args.marrow / "bin/marrow" if args.marrow.is_dir() else args.marrow
        header["marrow_sha256"] = reference.sha256(binary)
    report, status = {}, 125

    def verdict(fine):
        return (1 if not all(lab.checks.values()) else
                2 if not all(lab.expected.values()) else fine)

    try:
        lab.execute()
        status = verdict(0)
    except Stopped as error:
        status, report["stopped"] = 1, str(error)
    except cluster.NodeExit as error:
        report["error"] = str(error)
        lab.log_tails()
        if error.name == "relay":
            lab.check("the target stays up", False, str(error))
        status = verdict(125)
    except cluster.Stop as stop:
        status = 128 + stop.signum
    except Exception as error:  # a harness failure still reports what it saw
        lab.log(traceback.format_exc())
        lab.log_tails()
        report["error"] = f"{type(error).__name__}: {error}"
        status = verdict(125)
    finally:
        for signum in cluster.SIGNALS:
            signal.signal(signum, signal.SIG_IGN)
        lab.close()
    if status == 1 and (log := run / "relay/node.log").is_file():
        report["target_log"] = log.read_text(errors="replace").splitlines()[-40:]
    report = {"harness": header, "actions": lab.ids, "points": lab.points,
              "transactions": lab.transactions, "restarts": lab.restarts,
              "target_warnings": lab.warnings(), "checks": lab.checks, "scenario": lab.expected,
              **report, "pass": status == 0}
    if args.keep and lab.config.is_dir():
        lab.keep(args.keep.resolve(), report)
    print(json.dumps(report, indent=1, default=str), flush=True)
    return status


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--marrow", type=Path, help="the target: a marrow binary or release "
                        "prefix (default: a second stock node, the control)")
    parser.add_argument("--slot", type=float, default=0.2,
                        help="slot length in seconds (default 0.2: epochs of 30 s)")
    parser.add_argument("--keep", type=Path, help="copy launch files, logs, dumps and the report "
                        "to DIR (never keys)")
    args = parser.parse_args(argv)
    if args.marrow:
        args.marrow = args.marrow.resolve()
    return args


def main(argv, lab_type=Lifecycle, script=__file__):
    """Run `lab_type`: a follow-on scenario subclasses Lifecycle, overrides drive() and passes
    its own file as `script`, which runs again inside the namespaces."""
    args = parse_args(argv)
    if MOUNT_MARK in os.environ:
        return inside(args, Path(os.environ.pop(MOUNT_MARK)), lab_type)
    genesis11.pinned_inputs()  # fetches the inputs once, while there is still a network
    mount = tempfile.mkdtemp(prefix="marrow-vote-cycle.")
    try:
        if subprocess.run([*cluster.UNSHARE, "true"]).returncode:
            cluster.log("cannot make private user, network, mount and pid namespaces")
            return 125
        return subprocess.run([*cluster.UNSHARE, sys.executable, os.path.abspath(script),
                               *argv], env={**os.environ, MOUNT_MARK: mount}).returncode
    finally:
        os.rmdir(mount)


if __name__ == "__main__":
    for signum in cluster.SIGNALS:
        signal.signal(signum, cluster.interrupt)
    try:
        sys.exit(main(sys.argv[1:]))
    except cluster.Stop as stop:
        sys.exit(128 + stop.signum)
