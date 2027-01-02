#!/usr/bin/env python3
"""Arrival orders of real same-slot competitors at the relay (ROADMAP M4).

    arrivals.py [--marrow PATH] [--relay stock|marrow|both] [--scenario NAME]... [--keep DIR]

Inside the private namespaces of tools/cluster, two stock producers (its pinned node, Conway
from genesis) build a common chain, are partitioned until their next blocks fall in the same
slot on the same parent, and stop. They restart without keys and without peers, so that each
serves its chain unchanged, each behind its own proxy. For each scenario a new relay under
test, with the proxies as its only peers, and a new stock reader behind it sync the common
chain. The proxies then release the two competing headers and bodies in a set order and hold
all else: no other header can reach the relay. Each scenario runs twice, with the two servers
exchanged between the two roots of the relay.

B is the block that the Praos tie-break prefers (the lower VRF output), A the other one. The
relay and its reader must end on B, as with the stock relay.

worse-first: A, then, once adopted, B. Marrow must serve B while the switch commits.
better-first: B, then, once adopted, A, which must not displace it.
better-overtakes-slow-body: A's body is held in flight; B's header comes; the relay must take
    B while A's body is still held; then A's body comes.
slow-body-completes-first: both bodies are held; B's header comes while A's body is in
    flight; A completes first, then B.
worse-overtakes-slow-better: B's body is held in flight; A's header comes; the relay takes A;
    then B's body comes.
header-during-commit: B's header comes while the relay commits A.
worse-header-during-commit: A's header comes while the relay commits B.
body-during-commit: B's body arrives while the relay commits A.

In the commit scenarios the durable sync of the commit of `marrow run` waits while
holdsync.c (LD_PRELOAD, that process only) is armed; the stock relay gets the same releases
without a hold. The relay can publish the held block before that sync ends, as the stock node
does; a switch from the held block to another one waits for the sync.

stdout: one JSON report. Exit status: 0 all checks pass, 1 a check fails, 125 the harness
fails.
"""

import argparse
import ctypes
import json
import math
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "cluster"))
import cluster  # noqa: E402  the private network of tools/cluster
import peers  # noqa: E402

MARK = "MARROW_ARRIVALS_RUN"  # inside the namespaces: the folder for the run's tmpfs
SERVERS = {"producer1": cluster.RELAY_PORT + 1, "producer2": cluster.RELAY_PORT + 2}
PARTITION = {"producer1": 4301, "producer2": 4302}  # each producer's link to the other
PROXIES = (4001, 4002)  # the only roots of the relay under test
PREFIX = 8  # common blocks before the fork, at least
DECIDE = 5.0  # seconds for the relay to follow a release
HOLD = 1.5  # seconds that a commit stays held after the competitor went out
SETTLE = 2.0  # seconds after the last step before the tips are read
ROLL_FORWARD, AWAIT_REPLY = b"\x83\x02", b"\x81\x01"  # ChainSync [2, header, tip] and [1]


def log(message):
    try:
        print(f"arrivals: {message}", file=sys.stderr, flush=True)
    except OSError:
        pass


def header_hash(message):
    """The hash of the header of a RollForward."""
    return peers.blake2b(peers.decode(message)[0][1][1][2]).hex()


def vrf_output(block):
    """What the Praos tie-break compares: the VRF output in a Babbage or Conway header."""
    return peers.decode(peers.block_parts(block)[1][0])[0][0][5][0]


def ms(seconds):
    return None if seconds is None else round(1000 * seconds, 1)


class Gate:
    """What a proxy lets through for one competing block: the headers of `headers`, and every
    block but those of `held`. `wanted` records when the server first offered a header or a
    block, so the relay had asked for it, and `sent` when it went to the relay."""

    def __init__(self, headers):
        self.headers, self.held = set(headers), set()
        self.wanted, self.sent = {}, {}

    def announces(self, message):
        return header_hash(message) in self.headers

    def passes(self, protocol, message):
        if protocol == peers.REMOTE_CHAIN_SYNC and message.startswith(ROLL_FORWARD):
            point = header_hash(message)
            key, passes = ("header", point), point in self.headers
        elif protocol == peers.BLOCK_FETCH and message.startswith(peers.MSG_BLOCK):
            point = peers.block_info(peers.decode(message)[0][1][2])["hash"]
            key, passes = ("block", point), point not in self.held
        else:
            return True
        now = time.monotonic()
        self.wanted.setdefault(key, now)
        if passes:
            self.sent.setdefault(key, now)
        return passes


class Proxy(peers.MessageLink):
    """A MessageLink in front of one server that forges nothing. Before a header that waits,
    the relay gets AwaitReply, as from a server that does not have it yet, so that no
    ChainSync time limit runs."""

    def __init__(self, port):
        super().__init__(port, 0, 0, None, True)

    def serve(self, target, gate):
        """Closes the connections and offers `target` through `gate` to new ones."""
        self.down()
        self.flushes.clear()
        self.target, self.gate = target, gate
        self.up()

    def units(self, header, body, from_target, partial):
        session = partial.setdefault("chain-sync", {"awaiting": False})
        units = []
        for stream, unit in super().units(header, body, from_target, partial):
            if isinstance(unit, tuple):
                if stream & 0x7FFF == peers.REMOTE_CHAIN_SYNC and unit[1].startswith(ROLL_FORWARD):
                    units.append((stream, (True, *unit, session)))  # may send AwaitReply first
                unit = (False, *unit, session)
            units.append((stream, unit))
        return units

    def verdict(self, stream, unit, from_target):
        if not isinstance(unit, tuple):
            return super().verdict(stream, unit, from_target)
        probe, head, message, session = unit
        protocol = stream & 0x7FFF
        if probe:
            if session["awaiting"] or self.gate.announces(message):
                return b""
            message = AWAIT_REPLY
        elif not self.gate.passes(protocol, message):
            return peers.HOLD
        if protocol == peers.REMOTE_CHAIN_SYNC:
            session["awaiting"] = message == AWAIT_REPLY
        return b"".join(head + len(part).to_bytes(2) + part
                        for part in (message[i:i + peers.SEGMENT]
                                     for i in range(0, len(message), peers.SEGMENT)))


class SyncHold:
    """holdsync.c in front of the sync calls of `marrow run`: while armed, the next sync of the
    write-ahead log waits."""

    def __init__(self, run):
        self.library, self.gate, self.mark = run / "holdsync.so", run / "hold", run / "hold.held"
        subprocess.run([os.environ.get("BLOOD_CC") or "cc", "-shared", "-fPIC", "-O2", "-Wall",
                        "-Werror", "-o", self.library, HERE / "holdsync.c", "-ldl"], check=True)

    def environment(self):
        return {"LD_PRELOAD": str(self.library), "MARROW_HOLD_SYNC": str(self.gate)}

    def arm(self):
        self.mark.unlink(missing_ok=True)
        self.gate.touch()

    def release(self):
        self.gate.unlink(missing_ok=True)

    def holder(self):
        """(process, thread, file) of the first sync that waits, or None."""
        try:
            pid, thread, path = self.mark.read_text().split()
        except (FileNotFoundError, ValueError):
            return None
        return int(pid), int(thread), path


class Trial:
    """One relay under test behind the two proxies, with its reader, at the common chain."""

    def __init__(self, network, fork, proxies, swap, hold):
        self.network, self.hold = network, hold  # hold: None for the stock relay
        self.parent = fork["prefix"][-1]
        self.hash = {x: fork[x]["hash"] for x in "AB"}
        self.names = {self.parent: "P", **{h: x for x, h in self.hash.items()}}
        self.gates = {x: Gate(fork["prefix"]) for x in "AB"}
        self.order = "BA" if swap else "AB"  # the blocks behind the first and the second root
        self.proxy = dict(zip(self.order, proxies))
        for x in "AB":
            self.proxy[x].serve(SERVERS[fork[x]["producer"]], self.gates[x])
        self.checks, self.commit = {}, None
        self.held_at = self.commit_end = None
        self.relay = self.reader = None  # their observers

    def tip(self, observer):
        chain = observer.snapshot()
        return chain[-1]["hash"] if chain else None

    def synced(self):
        """Both at the common chain, and the relay asked each server for its next header."""
        return (self.tip(self.relay) == self.tip(self.reader) == self.parent
                and all(("header", self.hash[x]) in self.gates[x].wanted for x in "AB"))

    def announce(self, x):
        self.gates[x].headers.add(self.hash[x])
        self.proxy[x].release()

    def hold_body(self, x):
        self.gates[x].held.add(self.hash[x])

    def send_body(self, x):
        self.gates[x].held.discard(self.hash[x])
        self.proxy[x].release()

    def requested(self, x):
        self.checks[f"the relay asked for the body of {x}"] = bool(self.network.wait(
            lambda: ("block", self.hash[x]) in self.gates[x].wanted, DECIDE))

    def adopts(self, x):
        self.checks[f"the relay and the reader took {x}"] = bool(self.network.wait(
            lambda: self.tip(self.relay) == self.tip(self.reader) == self.hash[x], DECIDE))

    def arm(self):
        if self.hold:
            self.hold.arm()

    def committing(self, x):
        """Waits until the relay commits x: `marrow run` waits in the sync of the commit. The
        stock relay is not held; this returns as soon as the body of x went to it."""
        if not self.hold:
            deadline = time.monotonic() + DECIDE
            while ("block", self.hash[x]) not in self.gates[x].sent and time.monotonic() < deadline:
                time.sleep(0.001)
            return
        holder = self.network.wait(self.hold.holder, DECIDE)
        self.held_at = time.monotonic()
        self.checks[f"the commit of {x} waits in the sync of the write-ahead log"] = bool(holder)
        if holder:
            pid, thread, path = holder
            self.commit = {"of": x, "thread": "main" if pid == thread else "other",
                           "file": Path(path).name}

    def commit_ends(self):
        if self.hold:
            self.network.pause(HOLD)
            self.commit_end = time.monotonic()
            self.hold.release()

    def evaluate(self):
        a, b = self.hash["A"], self.hash["B"]
        final = {role: self.names.get(tip := self.tip(observer), tip)
                 for role, observer in (("relay", self.relay), ("reader", self.reader))}
        took = self.relay.adopted.get(b, [])
        self.checks["the relay and the reader end on B"] = final == {"relay": "B", "reader": "B"}
        self.checks["the relay never went back to A"] = bool(took) and all(
            t < took[0] for t in self.relay.adopted.get(a, []))
        # From when the relay had all it needs for B: its header, its body and, for a switch from a
        # block whose commit is held, the end of that commit. Marrow publishes a validated block
        # before its commit ends, but a rollback waits for the commit.
        sent = self.gates["B"].sent
        switch = self.commit is not None and self.commit["of"] == "A"
        ready = max(sent.get(("header", b), math.inf), sent.get(("block", b), math.inf),
                    (self.commit_end or 0) if switch else 0)
        decision = took[0] - ready if took else None
        self.checks[f"the relay took B within {DECIDE:g} s"] = (decision is not None
                                                             and 0 <= decision < DECIDE)
        events = [(self.held_at, "commit held"), (self.commit_end, "commit released")]
        for x, h in self.hash.items():
            gate = self.gates[x]
            events += [(gate.sent.get(("header", h)), f"sent header {x}"),
                       (gate.wanted.get(("block", h)), f"asked body {x}"),
                       (gate.sent.get(("block", h)), f"sent body {x}")]
            for role, observer in (("relay", self.relay), ("reader", self.reader)):
                events += [(t, f"{role} {x}") for t in observer.adopted.get(h, [])]
        events = sorted((t, what) for t, what in events if t is not None)
        start = events[0][0] if events else 0
        reader = self.reader.adopted.get(b, [])
        return {"order": self.order, "final": final, "decision_ms": ms(decision),
                "reader_after_relay_ms": ms(reader[0] - took[0]) if reader and took else None,
                "headers_after_b_was_ready": sum(
                    kind == "header" and t > ready
                    for gate in self.gates.values() for (kind, _), t in gate.sent.items()),
                **({"commit": self.commit} if self.commit else {}),
                "timeline_ms": [[ms(t - start), what] for t, what in events]}


def worse_first(t):
    t.arm()
    t.announce("A")
    if t.hold:
        # Do not let the sync of A take the hold meant for the switch.
        t.committing("A")
        t.hold.release()
        t.checks["the first write resumed"] = bool(t.network.wait(
            lambda: not t.hold.mark.exists(), DECIDE))
    t.adopts("A")
    t.arm()
    t.announce("B")
    t.committing("B")
    t.adopts("B")
    if t.hold:
        t.checks["a worker commits the switch"] = bool(
            t.commit and t.commit["of"] == "B" and t.commit["thread"] == "other")
        t.checks["the reader took B before its sync ended"] = bool(
            t.hold.holder() and t.tip(t.reader) == t.hash["B"])
        t.commit_ends()


def better_first(t):
    t.announce("B")
    t.adopts("B")
    t.announce("A")


def better_overtakes_slow_body(t):
    t.hold_body("A")
    t.announce("A")
    t.requested("A")
    t.announce("B")
    t.adopts("B")  # while the body of A is still held
    t.send_body("A")


def slow_body_completes_first(t):
    t.hold_body("A")
    t.hold_body("B")
    t.announce("A")
    t.requested("A")
    t.announce("B")
    t.requested("B")
    t.send_body("A")
    t.adopts("A")
    t.send_body("B")
    t.adopts("B")


def worse_overtakes_slow_better(t):
    t.hold_body("B")
    t.announce("B")
    t.requested("B")
    t.announce("A")
    t.adopts("A")
    t.send_body("B")
    t.adopts("B")


def header_during_commit(t):
    t.arm()
    t.announce("A")
    t.committing("A")
    t.announce("B")
    t.commit_ends()
    t.adopts("B")


def worse_header_during_commit(t):
    t.arm()
    t.announce("B")
    t.committing("B")
    t.announce("A")
    t.commit_ends()
    t.adopts("B")


def body_during_commit(t):
    t.hold_body("A")
    t.hold_body("B")
    t.announce("A")
    t.announce("B")
    t.requested("A")
    t.requested("B")
    t.arm()
    t.send_body("A")
    t.committing("A")
    t.send_body("B")
    t.commit_ends()
    t.adopts("B")


SCENARIOS = {scenario.__name__.replace("_", "-"): scenario for scenario in (
    worse_first, better_first, better_overtakes_slow_body, slow_body_completes_first,
    worse_overtakes_slow_better, header_during_commit, worse_header_during_commit,
    body_during_commit)}


class Network(cluster.Cluster):
    def forge(self):
        """Partitions the stock producers until their next blocks compete in one slot. Returns
        the common chain and the two blocks, and leaves the producers stopped."""
        links = []
        for i, name in enumerate(self.producers, 1):
            links.append(peers.Link(PARTITION[name], SERVERS[self.producers[2 - i]], 0.02))
            keys = self.run / f"testnet/pools-keys/pool{i}"
            self.stock_node(name, SERVERS[name], [PARTITION[name]],
                            ["--shelley-kes-key", keys / "kes.skey",
                             "--shelley-vrf-key", keys / "vrf.skey",
                             "--shelley-operational-certificate", keys / "opcert.cert"])
        for name in self.producers:
            self.nodes[name].start()
        for name in self.producers:
            self.listening(name, SERVERS[name])
            self.observers[name] = peers.Observer(name, str(self.socket(name)), self.args.magic)
            self.observers[name].start()
        first, second = (self.observers[name] for name in self.producers)

        def agreed():
            chain = first.snapshot()
            if len(chain) >= PREFIX and [b["hash"] for b in chain] == [
                    b["hash"] for b in second.snapshot()]:
                return chain
            return None

        for partitions in range(1, 101):
            if not (common := self.wait(agreed, 60)):
                raise cluster.Failure("the producers do not agree on a chain")
            for link in links:
                link.mute()
            self.wait(lambda: max(len(first.snapshot()), len(second.snapshot())) > len(common), 10)
            self.pause(0.5)  # a block of the same slot from the other producer
            chains = [first.snapshot(), second.snapshot()]
            n = cluster.common_prefix(*chains)
            if (all(len(chain) > n for chain in chains)
                    and (chains[0][n]["slot"], chains[0][n]["block"])
                    == (chains[1][n]["slot"], chains[1][n]["block"])):
                break
            for link in links:
                link.deliver()
        else:
            raise cluster.Failure("no same-slot fork in 100 partitions")
        blocks = []
        for name, chain in zip(self.producers, chains):
            facts = chain[n]
            if self.pools.get(facts["issuer"]) != name:
                raise cluster.Failure(f"the block of {name} has another issuer")
            blocks.append({"producer": name, "hash": facts["hash"], "slot": facts["slot"],
                           "block": facts["block"],
                           "vrf": vrf_output(self.observers[name].wire[facts["hash"]])})
        better, worse = sorted(blocks, key=lambda block: block["vrf"])
        for name in self.producers:
            self.observers.pop(name).stop()
        for name in self.producers:
            self.nodes.pop(name).stop()
        return {"partitions": partitions, "prefix": [b["hash"] for b in chains[0][:n]],
                "A": worse, "B": better}

    def stock_env(self, name):
        return {"PATH": os.defpath, "HOME": str(self.run / name)}

    def serve(self, fork):
        """The producers again, without keys and without peers: each serves its chain."""
        topology = self.config / "server-topology.json"
        topology.write_text(json.dumps({"localRoots": [], "publicRoots": [],
                                        "bootstrapPeers": None, "useLedgerAfterSlot": -1}) + "\n")
        for name in self.producers:
            node = cluster.Node(name, self.run / name, self.run_argv(
                self.node_bin, name, SERVERS[name], self.config / f"{name}.json", topology),
                self.stock_env(name))
            node.log = node.folder / "server.log"
            self.nodes[name] = node
            node.start()
        for block in (fork["A"], fork["B"]):
            name, expected = block["producer"], [*fork["prefix"], block["hash"]]
            self.listening(name, SERVERS[name])
            observer = peers.Observer(name, ("127.0.0.1", SERVERS[name]), self.args.magic)
            observer.start()
            served = self.wait(lambda: [b["hash"] for b in observer.snapshot()
                                        [:len(expected)]] == expected, 30)
            observer.stop()
            if not served:
                raise cluster.Failure(f"{name} does not serve its branch")

    def launch(self, name, role, port, binary, env):
        """Starts a node of the configuration of `role` with an empty database; its observer."""
        folder = self.run / name
        folder.mkdir()
        argv = self.run_argv(binary, name, port, self.config / f"{role}.json",
                             self.config / f"{role}-topology.json")
        self.nodes[name] = cluster.Node(name, folder, argv, env)
        self.nodes[name].start()
        self.listening(name, port)
        self.observers[name] = observer = peers.Observer(name, ("127.0.0.1", port),
                                                         self.args.magic)
        observer.start()
        return observer

    def retire(self, name):
        if observer := self.observers.pop(name, None):
            observer.stop()
        if node := self.nodes.pop(name, None):
            node.stop()
        shutil.rmtree(self.run / name / "db", ignore_errors=True)

    def trial(self, number, kind, scenario, trial):
        names = relay, reader = f"relay-{number}", f"reader-{number}"
        result = {"relay": kind, "scenario": scenario, "order": trial.order}
        try:
            if kind == "marrow":
                binary, env = self.marrow_bin, {**self.marrow_env, **trial.hold.environment()}
            else:
                binary, env = self.node_bin, self.stock_env(relay)
            trial.relay = self.launch(relay, "relay", cluster.RELAY_PORT, binary, env)
            trial.reader = self.launch(reader, "reader", cluster.READER_PORT, self.node_bin,
                                       self.stock_env(reader))
            synced = "the relay and the reader reached the common chain through both servers"
            trial.checks[synced] = bool(self.wait(trial.synced, 30))
            if trial.checks[synced]:
                SCENARIOS[scenario](trial)
                self.pause(SETTLE)
                result.update(trial.evaluate())
                if scenario == "better-first":
                    a = trial.hash["A"]
                    trial.checks["the losing header arrived without a fetch of its body"] = (
                        ("header", a) in trial.gates["A"].sent
                        and ("block", a) not in trial.gates["A"].wanted)
        except cluster.NodeExit as error:
            if error.name not in names:
                raise
            trial.checks[f"{error.name} stays up"] = False
        finally:
            if trial.hold:
                trial.hold.release()
            for name in names:
                self.retire(name)
        result.update(checks=trial.checks, **{"pass": all(trial.checks.values())})
        if not result["pass"]:
            path = self.run / relay / "node.log"
            result["relay_log"] = path.read_text(errors="replace").splitlines()[-20:]
        seen = " ".join(what.split()[-1] for _, what in result.get("timeline_ms", [])
                        if what.startswith("relay "))
        failed = [check for check, passed in trial.checks.items() if not passed]
        log(f"{kind:6} {scenario} [{trial.order}]: relay {seen or '-'}, decision "
            f"{result.get('decision_ms')} ms: {'FAIL ' + '; '.join(failed) if failed else 'pass'}")
        return result

    def execute(self):
        self.make_genesis()
        hold = None
        if self.args.marrow:
            self.prepare_marrow()
            hold = SyncHold(self.run)
        fork = self.forge()
        a, b = fork["A"], fork["B"]
        log(f"same-slot fork at slot {a['slot']}, block {a['block']}, after {len(fork['prefix'])} "
            f"common blocks ({fork['partitions']} partitions): A {a['hash'][:16]} "
            f"({a['producer']}), B {b['hash'][:16]} ({b['producer']}, lower VRF)")
        self.serve(fork)
        proxies = [Proxy(port) for port in PROXIES]
        self.write_node("relay", PROXIES)
        self.write_node("reader", [cluster.RELAY_PORT])
        if self.args.marrow:
            self.write_manifest()
        kinds = ["stock", "marrow"] if self.args.relay == "both" else [self.args.relay]
        trials, number, load = [], 0, [os.getloadavg()[0]]
        for swap in (False, True):
            for scenario in self.args.scenario:
                for kind in kinds:
                    number += 1
                    trials.append(self.trial(number, kind, scenario, Trial(
                        self, fork, proxies, swap, hold if kind == "marrow" else None)))
        checks = {"every trial passes": all(t["pass"] for t in trials)}
        if self.args.relay == "both":
            ends = {}
            for t in trials:
                ends.setdefault((t["scenario"], t["order"]), {})[t["relay"]] = t.get("final")
            checks["marrow ends on the same blocks as the stock relay"] = all(
                e["stock"] and e["stock"] == e["marrow"] for e in ends.values())
        for block in (a, b):
            block["vrf"] = block["vrf"].hex()[:16]
        load.append(os.getloadavg()[0])
        return {"harness": {"node": f"cardano-node {cluster.NODE_RELEASE}", "relay": self.args.relay,
                            "k": self.args.k, "f": self.args.f, "load_start_end": load},
                "fork": {"parent": fork["prefix"][-1], "common_blocks": len(fork["prefix"]),
                         "partitions": fork["partitions"], "A": a, "B": b},
                "trials": trials, "checks": checks, "pass": all(checks.values())}


def inside(args, run):
    """Runs in the private namespaces."""
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.mount(b"tmpfs", os.fsencode(run), b"tmpfs", 0, b"mode=700,size=4g"):
        raise cluster.Failure(f"cannot mount a tmpfs: {os.strerror(ctypes.get_errno())}")
    libc.prctl(47, 4, 0, 0, 0)  # PR_CAP_AMBIENT_CLEAR_ALL, as cluster.inside
    os.umask(0o077)  # the node refuses keys that others can read
    network = Network(args, run, *cluster.pinned_inputs())
    report, status = {}, 125
    try:
        report = network.execute()
        status = 0 if report["pass"] else 1
    except cluster.Stop as stop:
        status = 128 + stop.signum
        log(f"stopped by signal {stop.signum}")
    except (cluster.Failure, OSError, subprocess.SubprocessError, ValueError, KeyError) as error:
        log(f"failed: {type(error).__name__}: {error}")
        network.log_tails()
    finally:
        for signum in cluster.SIGNALS:
            signal.signal(signum, signal.SIG_IGN)
        network.close()
    if args.keep and network.config.is_dir():
        network.keep(args.keep.resolve(), report)
    if status in (0, 1):
        print(json.dumps(report, indent=1), flush=True)
    return status


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--marrow", type=Path, help="marrow binary or release prefix")
    parser.add_argument("--relay", choices=("stock", "marrow", "both"),
                        help="default: both with --marrow, else stock")
    parser.add_argument("--scenario", action="append", choices=SCENARIOS, help="default: all")
    parser.add_argument("--keep", type=Path, help="copy configurations, genesis, manifest, "
                        "logs and report to DIR (never keys)")
    args = parser.parse_args(argv)
    args.relay = args.relay or ("both" if args.marrow else "stock")
    if args.relay != "stock" and not args.marrow:
        parser.error("--relay marrow needs --marrow")
    args.scenario = args.scenario or list(SCENARIOS)
    # The private network of tools/cluster: an epoch longer than the run.
    args.producers, args.k, args.f, args.epoch = 2, 10, 0.5, 500
    args.conway_epoch, args.magic = 0, 4242
    return args


def main(argv):
    args = parse_args(argv)
    if MARK in os.environ:
        return inside(args, Path(os.environ.pop(MARK)))
    cluster.pinned_inputs()  # fetches the inputs once, while there is still a network
    mount = tempfile.mkdtemp(prefix="marrow-arrivals.")
    try:
        if subprocess.run([*cluster.UNSHARE, "true"]).returncode:
            log("cannot make private user, network, mount and pid namespaces")
            return 125
        return subprocess.run([*cluster.UNSHARE, sys.executable, os.path.abspath(__file__), *argv],
                              env={**os.environ, MARK: mount}).returncode
    finally:
        os.rmdir(mount)


if __name__ == "__main__":
    for signum in cluster.SIGNALS:
        signal.signal(signum, cluster.interrupt)
    try:
        sys.exit(main(sys.argv[1:]))
    except cluster.Stop as stop:
        sys.exit(128 + stop.signum)
