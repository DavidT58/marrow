#!/usr/bin/env python3
"""Stock leader schedules through Marrow as a relay, over short epochs of a private network (P1).

    leadership.py [--marrow PATH] [--mode run|serve]... [--slot SECONDS]

One run makes a disposable node 11.2.4 network from genesis11.py's `create-testnet-data` files in
private user, network, mount and pid namespaces (loopback only, tmpfs): a stock producer with the
keys of all three pools, a stock reference node behind it, and behind the reference the targets,
Marrow `run` and `serve` (--marrow), or a second stock node (the control). Epochs have 200 slots,
k = 10, f = 0.5. cardano-cli 11.2.4 is a black box: `query leadership-schedule` on the socket of
each node with the disposable VRF keys.

  epoch 1  --current; --next, which the CLI refuses before the last 3 k / f slots of an epoch.
           Then a stock payment of 2,000,000 ADA from a genesis key to one delegator: its pool
           gains stake, which leads from epoch 3. In the last slots: --next
  epoch 2  --current and the refusal, without a payment; in the last slots: --next
  epoch 3  the same
  epoch 4  --current; then each target is killed (SIGKILL) and started again from its database
           while its only peer is unreachable, and asked again
  epoch 5  --current, after each target crossed an epoch boundary from its recovered state

The CLI runs while every node holds one point: the proxy between the producer and the reference
withholds the producer's new blocks, and the producer forges on, as a producer that stops for more
than 3 k / f slots can never forge again. Each target must answer as the reference: the
schedules, the refusals, stake-snapshot, stake-distribution, protocol-state and
protocol-parameters. Each --next must equal the --current of the following
epoch. Every block that a node had on its chain in epochs 1 to 5 must be at a slot of the schedule
of its pool. Every pool must have an eligible slot in each schedule and a block in each of the
epochs 1 to 3, and the pools are those of the genesis.

stdout: one JSON receipt with counts, times, stake shares and results, never a key, address, pool
ID, hash or slot of a schedule. Exit status: 0 all checks pass, 1 a check fails, 125 the lab fails.
"""
import argparse
import contextlib
import ctypes
import json
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time
import traceback
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import genesis11  # noqa: E402  the CLI's genesis files and the lab of their nodes; sets sys.path
import cluster  # noqa: E402
import peers  # noqa: E402  the proxy and the chain observers
import reference  # noqa: E402  sha256 of the binary under test

MOUNT_MARK = "MARROW_LEADERSHIP_RUN"  # inside the namespaces: the folder for the run's tmpfs
MAGIC = genesis11.MAGIC
# 10 k / f slots per epoch, the least: --next is answered in the last 3 k / f = 60 slots.
SCALE = {**genesis11.SCALE, "epochLength": 200, "securityParam": 10}
EPOCH = SCALE["epochLength"]
# The last slots in which the CLI answers --next, and from which the candidate nonce is fixed.
WINDOW, FREEZE = (round(n * SCALE["securityParam"] / SCALE["activeSlotsCoeff"]) for n in (3, 4))
WHOLE = (1, 2, 3)  # the epochs checked whole: the CLI has no "set" stake in epoch 0
CHANGE_EPOCH = 1
# The restart comes after every --next: a slow start cannot then miss the window of one.
RESTART_EPOCH, LAST_EPOCH = 4, 5
MOVED = 2_000_000_000_000  # lovelace, a tenth of the delegated supply
LINK_PORT, FEED_PORT = 4100, 4101  # proxies: targets to reference, reference to producer
# genesis11 puts slot 0 10 s after it writes the genesis; what follows takes longer on a loaded
# host, and a chain without a block in its first 3 k / f slots never starts.
LEAD = 30
PORTS = {"run": genesis11.TARGET_PORT, "serve": genesis11.TARGET_PORT + 5,
         "stock": genesis11.TARGET_PORT}
# What the CLI computes a schedule from; the first one names the pools and their stake.
DATA = (("stake-snapshot", "--all-stake-pools"), ("stake-distribution",), ("protocol-state",),
        ("protocol-parameters",))
# Why the CLI refuses --next. Before the window the era history does not reach the next epoch yet.
REFUSALS = (("the next epoch is past the forecast horizon", "PastHorizon"),
            ("the next epoch is past the forecast horizon", "calculating the slot range"),
            ("the stake distribution is not stable yet", "currently unstable"),
            ("the candidate nonce is still evolving", "still evolving"))
IDENTIFIER = re.compile(r"[0-9a-fA-F]{32,}|\b(?:pool|stake|addr)\w*1[02-9ac-hj-np-z]{20,}")


class Unmet(Exception):
    """A target fails a requirement without which the rest proves nothing."""


def log(message):
    print(f"leadership: {message}", file=sys.stderr, flush=True)


def redacted(text):
    return IDENTIFIER.sub("<id>", text)


def refusal_reason(answer):
    """Why the CLI refused a schedule; None for another error or for a schedule."""
    status, value = answer
    if status == "refused":
        return next((why for why, mark in REFUSALS if mark in value), None)
    return None


class Lab(genesis11.Lab):
    """genesis11's genesis and nodes: a producer with every pool, a reference behind it and the
    targets behind the reference. A proxy before the reference holds it at one point; one before
    the targets can take their only peer away."""

    def __init__(self, args, run, stock, release):
        super().__init__(argparse.Namespace(marrow=args.marrow, magic=MAGIC, conway_epoch=0,
                                            producers=genesis11.POOLS, k=None, epoch=None),
                         run, stock, release, None)
        self.slot, self.link, self.feed = args.slot, None, None
        self.targets = args.mode if args.marrow else ["stock"]
        self.compared = ["reference", *self.targets]
        self.checks, self.restarts, self.restarted = {}, {}, {}
        self.current, self.early, self.following, self.stake = {}, {}, {}, {}  # by epoch

    def check(self, name, ok):
        """`name` passes only if every look at it passes."""
        if not ok and self.checks.get(name, True):
            log(f"FAIL: {name}")
        self.checks[name] = self.checks.get(name, True) and bool(ok)

    # The network

    def setup(self):
        if self.args.marrow:
            self.prepare_marrow()  # before the genesis: the chain's clock runs from there
        genesis11.LEAD = LEAD
        self.generate("cli", {**SCALE, "slotLength": self.slot}, None)
        self.ids = {f"pool{i}": self.cli(
            "conway", "stake-pool", "id", "--cold-verification-key-file",
            self.run / f"testnet/pools-keys/pool{i}/cold.vkey", "--output-hex").strip()
            for i in range(1, genesis11.POOLS + 1)}
        self.pools = {ident: label for label, ident in self.ids.items()}

    def run_argv(self, binary, name, port, config, topology):
        if binary != self.marrow_bin or name != "serve":
            return super().run_argv(binary, name, port, config, topology)
        return [binary, "serve", "--cardano-config", config, "--topology", topology,
                "--data-dir", self.run / name / "db", "--socket-path", self.socket(name),
                "--bind-addr", "127.0.0.1", "--port", str(port), "--peer-sharing=false",
                "--storage-mode", "core"]

    def start_chain(self):
        """Start the stock producer and reference at once: a chain without a block in its first
        3 k / f slots never starts, and the targets take longer to check and start."""
        self.stock_node("producer", genesis11.PRODUCER_PORT, [],
                        ["--bulk-credentials-file", self.bulk])
        self.feed = peers.Link(FEED_PORT, genesis11.PRODUCER_PORT, 0)
        self.stock_node("reference", genesis11.REFERENCE_PORT, [FEED_PORT])
        late = time.time() - self.start
        log(f"starting the chain {late:+.0f} s from slot 0")
        if late > WINDOW * self.slot:
            raise cluster.Failure("the setup took too long for the chain to start")
        self.launch("producer", "reference")
        if not self.wait(lambda: self.last_slot("reference") >= 0,
                         max(0, -late) + WINDOW * self.slot + 10):
            raise cluster.Failure("the chain made no block in its first 3 k / f slots")

    def start_targets(self):
        self.link = peers.Link(LINK_PORT, genesis11.REFERENCE_PORT, 0)
        if not self.args.marrow:
            self.stock_node("stock", PORTS["stock"], [LINK_PORT])
        else:
            config, topology = self.write_node("relay", [LINK_PORT])  # what the manifest pins
            for mode in self.targets:
                (self.run / mode).mkdir()
                argv = self.run_argv(self.marrow_bin, mode, PORTS[mode], config, topology)
                self.nodes[mode] = cluster.Node(mode, self.run / mode, argv, self.marrow_env)
            self.write_manifest()
            checked = self.check_config()
            if not checked["pass"]:
                raise Unmet("marrow check-config refuses the launch: "
                            + redacted(str(checked.get("error", checked.get("output")))[:600]))
        self.launch(*self.targets)

    def launch(self, *names):  # `start` is the system start time that genesis11 sets
        for name in names:
            self.nodes[name].start()
        for name in names:
            node = self.nodes[name]
            port = int(node.argv[node.argv.index("--port") + 1])
            self.listening(name, port)
            if name in self.compared:
                self.observers[name] = peers.Observer(name, ("127.0.0.1", port), MAGIC)
                self.observers[name].start()

    def listening(self, name, port):
        """cluster.Cluster.listening with a longer limit: on a loaded build host a node can take
        more than 30 s to open its port."""
        def connects():
            try:
                socket.create_connection(("127.0.0.1", port), timeout=1).close()
                return True
            except OSError:
                return False

        if not self.wait(connects, 120):
            raise cluster.Failure(f"{name} does not listen on port {port}")

    # One point

    def point(self, name):
        """(slot, hash) of the node's tip, or None at origin or without an answer."""
        tip = self.tip(name)
        return tip and tip[0]

    def last_slot(self, name):
        chain = self.observers[name].snapshot()
        return chain[-1]["slot"] if chain else -1

    def agreed(self):
        """The point that every compared node holds, unchanged over three looks."""
        seen = []

        def settled():
            time.sleep(0.2)
            seen.append(tuple(self.point(name) for name in self.compared))
            return (len(seen) >= 3 and seen[-1][0] and len(set(seen[-1])) == 1
                    and seen[-3] == seen[-2] == seen[-1])

        if not self.wait(settled, 60):
            slots = {name: point and point[0] for name, point in zip(self.compared, seen[-1])}
            raise Unmet(f"the nodes did not reach one point: tip slots {slots}")
        return seen[-1][0]

    @contextlib.contextmanager
    def frozen(self, after, until):
        """Once the reference passed slot `after`, withhold the producer's new blocks from it;
        while the block runs, yield the point that every compared node then holds, before slot
        `until`."""
        if not self.wait(lambda: self.last_slot("reference") >= after,
                         self.start + after * self.slot - time.time() + 60):
            raise cluster.Failure(f"the chain did not reach slot {after}")
        self.feed.mute()
        try:
            point = self.agreed()
            if not after <= point[0] < until:
                raise cluster.Failure(f"the nodes were held at slot {point[0]}, "
                                      f"not in [{after}, {until})")
            log(f"at slot {point[0]} (epoch {point[0] // EPOCH})")
            yield point
            if any(self.point(name) != point for name in self.compared):
                raise cluster.Failure("a node left the point while it was held")
        finally:
            self.feed.deliver()

    # The stock CLI

    def query(self, node, *argv):
        return self.cli("conway", "query", *argv, "--testnet-magic", MAGIC, "--socket-path",
                        self.socket(node))

    def schedule(self, node, pool, which):
        """("ok", {slot: time}) or ("refused", the CLI's whole error) of `pool` on `node`."""
        argv = [self.cli_bin, "conway", "query", "leadership-schedule", "--genesis",
                self.genesis["shelley"][0], "--stake-pool-id", self.ids[pool],
                "--vrf-signing-key-file", self.run / f"testnet/pools-keys/{pool}/vrf.skey",
                f"--{which}", "--output-json", "--testnet-magic", str(MAGIC), "--socket-path",
                self.socket(node)]
        try:  # not self.cli, which keeps only the end of a long error
            result = subprocess.run(argv, capture_output=True, text=True, timeout=60)
        except subprocess.TimeoutExpired:
            return "refused", "no answer within 60 s"
        if result.returncode:
            return "refused", result.stderr
        return "ok", {entry["slotNumber"]: entry["slotTime"]
                      for entry in json.loads(result.stdout)}

    def schedules(self, which):
        """{(node, pool): answer} of every compared node and pool."""
        jobs = [(node, pool) for node in self.compared for pool in self.ids]
        with ThreadPoolExecutor(4) as executor:
            return dict(zip(jobs, executor.map(lambda job: self.schedule(*job, which), jobs)))

    def data(self, node, argv):
        try:
            return genesis11.exact_json(self.query(node, *argv, "--output-json"))
        except cluster.Failure as error:
            if node == "reference":
                raise
            return redacted(str(error))

    def leader_data(self):
        """Compare what a schedule is computed from, and the pools in it, on every node. Returns
        the reference's "set" stake of each pool, which leads the current epoch."""
        jobs = [(node, argv) for node in self.compared for argv in DATA]
        with ThreadPoolExecutor(4) as executor:
            found = dict(zip(jobs, executor.map(lambda job: self.data(*job), jobs)))
        for node in self.compared:
            if node != "reference":
                for argv in DATA:
                    same = genesis11.difference(found["reference", argv], found[node, argv]) is None
                    self.check(f"leader data: {node} answers {argv[0]} as the reference", same)
            snapshot = found[node, DATA[0]]
            self.check("pools: every node has the genesis pools, each with stake, at every point",
                       isinstance(snapshot, dict) and set(snapshot["pools"]) == set(self.pools)
                       and all(pool["stakeSet"] > 0 for pool in snapshot["pools"].values()))
        pools = found["reference", DATA[0]]["pools"]
        return {label: pools[ident]["stakeSet"] for label, ident in self.ids.items()}

    # The events

    def restart(self, point):
        """SIGKILL every target while their only peer is unreachable and start them again: each
        must hold `point` again, and its answers then come from its database."""
        self.link.down()
        started = {}
        for name in self.targets:
            node = self.nodes[name]
            node.process.kill()
            node.process.wait()
            node.log.rename(node.folder / "before-restart.log")
            started[name] = time.monotonic()
            node.start()

        def recovered():
            time.sleep(0.2)
            for name in self.targets:
                if name not in self.restarts and self.point(name) == point:
                    self.restarts[name] = round(time.monotonic() - started[name], 2)
            return len(self.restarts) == len(self.targets)

        self.wait(recovered, 90)
        for name in self.targets:
            if name not in self.restarts:
                held = self.point(name)
                log(f"restart: {name} holds slot {held and held[0]}, not {point[0]}")
            self.check(f"restart: {name} recovered its tip from its database without a peer",
                       name in self.restarts and not self.link.live)
        self.restarted = self.schedules("current")
        self.leader_data()
        self.link.up()  # the next checkpoint requires the targets to follow again

    def move_stake(self):
        """A stock payment from a genesis key to delegator1: its pool gains MOVED lovelace.
        Returns the pool's label."""
        testnet, out = self.run / "testnet", self.run / "tx"
        out.mkdir()
        delegator, funder = testnet / "stake-delegators/delegator1", testnet / "utxo-keys/utxo1"
        net = ("--testnet-magic", MAGIC)
        node = (*net, "--socket-path", self.socket("producer"))
        sender = self.cli("conway", "address", "build", "--payment-verification-key-file",
                          funder / "utxo.vkey", *net).strip()
        receiver = self.cli("conway", "address", "build", "--payment-verification-key-file",
                            delegator / "payment.vkey", "--stake-verification-key-file",
                            delegator / "staking.vkey", *net).strip()
        funds = json.loads(self.query("producer", "utxo", "--address", sender, "--output-json"))
        source = max(funds, key=lambda ref: funds[ref]["value"]["lovelace"])
        self.cli("conway", "transaction", "build", *node, "--tx-in", source, "--tx-out",
                 f"{receiver}+{MOVED}", "--change-address", sender, "--out-file", out / "body")
        self.cli("conway", "transaction", "sign", "--tx-body-file", out / "body",
                 "--signing-key-file", funder / "utxo.skey", *net, "--out-file", out / "signed")
        txid = self.cli("conway", "transaction", "txid", "--output-text", "--tx-file",
                        out / "signed").strip()
        if txid.startswith("{"):
            txid = json.loads(txid)["txhash"]
        self.cli("conway", "transaction", "submit", "--tx-file", out / "signed", *node)

        def included():
            held = json.loads(self.query("reference", "utxo", "--address", receiver,
                                         "--output-json"))
            return any(ref.startswith(txid) for ref in held)

        if not self.wait(included, 30) or self.point("reference")[0] // EPOCH != CHANGE_EPOCH:
            raise cluster.Failure(f"the payment is not on the chain within epoch {CHANGE_EPOCH}")
        info = json.loads(self.query("reference", "stake-address-info", "--address",
                                     self.accounts["delegator1"][0]))
        return self.pools[info[0]["stakeDelegation"]["stakePoolHex"]]

    # The run

    def scenario(self):
        for epoch in WHOLE:
            with self.frozen(epoch * EPOCH + 2, (epoch + 1) * EPOCH - FREEZE):
                self.current[epoch] = self.schedules("current")
                self.early[epoch] = self.schedules("next")
                self.stake[epoch] = self.leader_data()
            if epoch == CHANGE_EPOCH:
                recipient = self.move_stake()
            end = (epoch + 1) * EPOCH
            with self.frozen(end - WINDOW + 2, end):
                self.following[epoch] = self.schedules("next")
                self.leader_data()
        epoch = RESTART_EPOCH  # no refusal to ask for: any point of the epoch serves
        with self.frozen(epoch * EPOCH + 2, (epoch + 1) * EPOCH) as point:
            self.current[epoch] = self.schedules("current")
            self.stake[epoch] = self.leader_data()
            self.restart(point)
        epoch = LAST_EPOCH
        with self.frozen(epoch * EPOCH + 2, (epoch + 1) * EPOCH) as point:
            self.current[epoch] = self.schedules("current")
            self.stake[epoch] = self.leader_data()
            if not self.wait(lambda: all(self.observers[name].snapshot()[-1]["hash"]
                                         == point[1].hex() for name in self.compared), 30):
                raise Unmet("an observer did not reach the last point")
            chains, seen = {}, {}
            for name in self.compared:
                observer = self.observers[name]
                with observer.lock:  # `blocks`: all that were ever on its chain
                    chains[name], seen[name] = list(observer.chain), list(observer.blocks.values())
        return self.judge(recipient, chains, seen)

    def without_paths(self, node, answer):
        """An answer of `node` without its paths, to compare errors of different nodes."""
        status, value = answer
        return answer if status == "ok" else (status, value.replace(str(self.run / node), "<node>"))

    def compare_with_reference(self, found, kind):
        """The receipt of one kind of schedule at one point: the reference's count of eligible
        slots of each pool, and whether each target gives the same slots and times."""
        receipt = {}
        for pool in self.ids:
            stock = found["reference", pool]
            same = {name: found[name, pool] == stock for name in self.targets}
            for name, ok in same.items():
                self.check(f"{kind} schedule: {name} equals the reference", ok)
            self.check("schedules: every pool has eligible slots in every answer", all(
                status == "ok" and slots for status, slots
                in (found[name, pool] for name in self.compared)))
            eligible = len(stock[1]) if stock[0] == "ok" else redacted(stock[1])[:600]
            receipt[pool] = {"eligible": eligible, **same}
        return receipt

    def judge(self, recipient, chains, seen):
        epochs = {epoch: {"current": self.compare_with_reference(found, "current")}
                  for epoch, found in self.current.items()}
        for epoch in WHOLE:
            epochs[epoch]["next"] = self.compare_with_reference(self.following[epoch], "next")
            for pool in self.ids:
                stock = self.early[epoch]["reference", pool]
                self.check("next schedule: the reference refuses it before its window",
                           refusal_reason(stock))
                for name in self.targets:
                    self.check(f"next schedule: {name} refuses it before its window as the "
                               "reference does",
                               self.without_paths(name, self.early[epoch][name, pool])
                               == self.without_paths("reference", stock))
                for name in self.compared:
                    self.check(f"next schedule: {name}'s equals its current schedule of the "
                               "following epoch", self.following[epoch][name, pool]
                               == self.current[epoch + 1][name, pool])
            first = self.early[epoch]["reference", next(iter(self.ids))]
            epochs[epoch]["next_before_window"] = (refusal_reason(first)
                                                   or redacted(str(first[1]))[:600])

        for name in self.compared:
            for block in seen[name]:
                epoch, pool = block["slot"] // EPOCH, self.pools.get(block["issuer"])
                if epoch in self.current:
                    status, slots = self.current[epoch][name, pool] if pool else ("unknown", None)
                    self.check(f"blocks: {name}: every block of epochs 1 to {LAST_EPOCH} is at an "
                               "eligible slot of its genesis pool",
                               status == "ok" and block["slot"] in slots)
        made = Counter((block["slot"] // EPOCH, self.pools.get(block["issuer"]))
                       for block in chains["reference"])
        self.check("blocks: every pool made a block in each of the epochs 1 to 3",
                   all(made[epoch, pool] for epoch in WHOLE for pool in self.ids))
        checked = {name: [b["hash"] for b in chain if b["slot"] // EPOCH in self.current]
                   for name, chain in chains.items()}
        for name in self.targets:
            self.check(f"blocks: {name}: the chain of epochs 1 to {LAST_EPOCH} is the reference's",
                       checked[name] == checked["reference"])
            self.check(f"restart: {name} answers the current schedule as before", all(
                self.restarted[name, pool] == self.current[RESTART_EPOCH]["reference", pool]
                for pool in self.ids))

        def gain(epoch, pool):
            return self.stake[epoch][pool] - self.stake[epoch - 1][pool]

        self.check("distribution: the payment counts for its pool from epoch 3 on",
                   gain(2, recipient) < MOVED <= gain(3, recipient)
                   and all(gain(3, pool) < MOVED for pool in self.ids if pool != recipient))
        for epoch, entry in epochs.items():
            total = sum(self.stake[epoch].values())
            entry["set_stake_share"] = {pool: round(stake / total, 4)
                                        for pool, stake in self.stake[epoch].items()}
            entry["blocks"] = {pool: made[epoch, pool] for pool in self.ids}
        return {"epochs": epochs,
                "payment": {"lovelace": MOVED, "pool": recipient, "epoch": CHANGE_EPOCH},
                "restart_seconds": self.restarts,
                "blocks_observed_in_checked_epochs": {
                    name: sum(block["slot"] // EPOCH in self.current for block in blocks)
                    for name, blocks in seen.items()}}

    def target_tails(self):
        tails = {}
        for name in self.targets:
            path = self.run / name / "node.log"
            if path.is_file():
                tails[name] = [redacted(line[:400]) for line in
                               path.read_text(errors="replace").splitlines()[-20:]]
        return tails


def inside(args, run):
    """Runs in the private namespaces."""
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.mount(b"tmpfs", os.fsencode(run), b"tmpfs", 0, b"mode=700,size=2g"):
        raise cluster.Failure(f"cannot mount a tmpfs: {os.strerror(ctypes.get_errno())}")
    libc.prctl(47, 4, 0, 0, 0)  # no ambient capabilities for the nodes and the CLI
    os.umask(0o077)  # the node refuses keys that others can read
    stock, release, _ = genesis11.pinned_inputs()
    lab = Lab(args, run, stock, release)
    receipt = {"node": f"cardano-node {genesis11.NODE_RELEASE}",
               "targets": lab.targets if args.marrow else "stock (control)",
               "network": {"magic": MAGIC, "pools": genesis11.POOLS, "epoch_slots": EPOCH,
                           "k": SCALE["securityParam"], "f": SCALE["activeSlotsCoeff"],
                           "slot_seconds": args.slot}}
    status = 125
    try:
        lab.setup()
        if args.marrow:
            receipt["marrow_sha256"] = reference.sha256(lab.marrow_bin)
        lab.start_chain()
        lab.start_targets()
        receipt |= lab.scenario()
        status = 0 if all(lab.checks.values()) else 1
    except cluster.Stop as stop:
        status = 128 + stop.signum
    except (Unmet, cluster.NodeExit) as error:
        if isinstance(error, Unmet) or error.name in lab.targets:
            lab.check(str(error), False)
            status = 1
        else:
            receipt["error"] = str(error)
    except (cluster.Failure, OSError, subprocess.SubprocessError, ValueError, KeyError,
            IndexError, TypeError) as error:
        receipt["error"] = redacted(f"{type(error).__name__}: {error}")
        log(redacted(traceback.format_exc()))
    finally:
        for signum in cluster.SIGNALS:
            signal.signal(signum, signal.SIG_IGN)
        if status:
            receipt["target_log_tails"] = lab.target_tails()
        lab.close()
    if "error" in receipt:
        log(f"failed: {receipt['error']}")
    receipt |= {"checks": lab.checks, "pass": status == 0}
    print(json.dumps(receipt, indent=1), flush=True)
    return status


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--marrow", type=Path, help="the targets: a marrow binary or release "
                        "prefix (default: one stock node, the control)")
    parser.add_argument("--mode", action="append", choices=("run", "serve"),
                        help="Marrow launch modes, repeatable (default: both, side by side)")
    parser.add_argument("--slot", type=float, default=SCALE["slotLength"],
                        help="slot length in seconds, at least 0.1 (default %(default)s)")
    args = parser.parse_args(argv)
    if args.mode and not args.marrow:
        parser.error("--mode needs --marrow")
    if not args.slot >= 0.1:
        parser.error("--slot is at least 0.1")
    args.mode = list(dict.fromkeys(args.mode or ("run", "serve")))
    args.marrow = args.marrow and args.marrow.resolve()
    # A release prefix's binary stands for the prefix: it loads its libraries from ../lib.
    binary = args.marrow
    if binary and binary.parent.name == "bin" and (binary.parents[1] / "lib").is_dir():
        args.marrow = binary.parents[1]
    return args


def main(argv):
    args = parse_args(argv)
    if MOUNT_MARK in os.environ:
        return inside(args, Path(os.environ.pop(MOUNT_MARK)))
    genesis11.pinned_inputs()  # fetches the inputs once, while there is still a network
    mount = tempfile.mkdtemp(prefix="marrow-leadership.")
    try:
        if subprocess.run([*cluster.UNSHARE, "true"]).returncode:
            log("cannot make private user, network, mount and pid namespaces")
            return 125
        return subprocess.run([*cluster.UNSHARE, sys.executable, os.path.abspath(__file__),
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
