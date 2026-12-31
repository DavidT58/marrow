#!/usr/bin/env python3
"""The lifetime of LocalStateQuery views of `marrow serve` and `marrow run`, through a live
k-limit branch switch.

    leases.py --marrow PATH [--mode serve|run] [--lifetime SECONDS] [--keep DIR]

PATH as for forkproof.py: a marrow binary or a release prefix with bin/marrow and lib/.

The network, the common prefix and the controlled chain selection are those of forkproof.py's
k-minority-boundary scenario. The control is cardano-node 10.5.3, which keeps an acquired state
until the client releases it. Sessions of both relays hold the old tip, a block of the old branch
and the fork point across the switch, which replaces the first two and leaves the third more than
k blocks behind the tip.

With `--mode serve` (the default) the relay runs in Dingo mode: `marrow serve` with
`--local-state-query-view-max-lifetime`.
- before the lifetime ends every answer (chain point, block number, era history, chain dependent
  state, and every era query of the release on one session of each block) is the one from before
  the switch, and the control's;
- the lifetime releases every pinned view (the snapshot gauge of the relay) and closes no session
  by itself; then a chain point, an era history and a chain dependent state query each close
  their session;
- MsgReAcquire and MsgRelease still work, and answer as the control.

Sessions on a block that stays on the chain answer byte for byte the same after their lifetime,
although the live tip has advanced. Once that block is pruned, the views that they opened again
still answer until their new lifetime ends, and then the next query closes each session.

With `--mode run` the relay is `marrow run`. Every answer stays the one from before the switch,
and the control's, after the switch and once the held blocks are pruned; MsgReAcquire and
MsgRelease work, and a session that closes pins nothing.

Exit status as forkproof.py.
"""

import argparse
import functools
import http.client
import json
import os
import re
import select
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import forkproof  # its probes import puts tools/cluster on the path

import cluster  # noqa: E402
import probes  # noqa: E402

LIFETIME = 30  # seconds: the switch and the checks before expiry need about 10
METRICS_PORT = 12798
RELAYS = forkproof.RELAYS
CONWAY = probes.CONWAY
STATE_QUERY = probes.n2c.STATE_QUERY
ACQUIRED = b"\x81\x01".hex()  # MsgAcquired
# Answered from the view alone, without ledger state.
SIMPLE = (("chain point", [3]), ("block number", [2]), ("era history", [0, [2, [0]]]))
CHAIN_DEP = ("chain dependent state", [13])  # an era query
# The first query of a session after expiry. The chain dependent state session also asks every
# era query before expiry.
CLOSING = {"chain point": [3], "era history": [0, [2, [0]]],
           "chain dependent state": [0, [0, [CONWAY, [13]]]]}
FULL = "chain dependent state"
ROLES = (*CLOSING, "reacquire tip", "reacquire point", "release")
# No data API, as a relay.
DINGO_YAML = """storageMode: "core"
runMode: "serve"
plugins:
  api:
    utxorpc:
      config:
        port: 0
"""


def ask(session, ledger):
    """{name: result bytes} of the SIMPLE queries and the era queries `ledger` in the held state;
    "closed" when the node closes the session."""
    found = {}
    try:
        for name, query in SIMPLE:
            found[name] = session.query(query)
        for name, query in ledger:
            found[name] = session.result(CONWAY, query)
    except (OSError, probes.utxo.Bad) as error:
        found["closed"] = str(error)
    return found


def replies(session, messages):
    """The replies to `messages` (MsgRelease [5] has none) and the answers after them."""
    found = []
    try:
        for message in messages:
            session.send(STATE_QUERY, message)
            if message != [5]:
                found.append(session.receive(STATE_QUERY).hex())
    except (OSError, probes.utxo.Bad) as error:
        return found, {"closed": str(error)}
    return found, ask(session, [CHAIN_DEP])


def answer_or_close(session, query):
    """None when the node closes the session instead of answering `query`, else what came."""
    session.socket.settimeout(15)
    try:
        session.send(STATE_QUERY, [3, query])
        reply = session.socket.recv(64)
    except TimeoutError:
        return "neither an answer nor a close in 15 s"
    except ConnectionError:
        return None
    return reply.hex() or None


class Leases(forkproof.Fork):
    """forkproof.Fork with its relay in Dingo mode and checks of the lifetime of its views."""

    def __init__(self, args, run, stock, release, apex, lifetime):
        super().__init__(args, run, stock, release, apex)
        self.lifetime = lifetime
        self.leases = self.results["leases"] = {"lifetime_s": lifetime}

    def prepare_marrow(self):
        super().prepare_marrow()
        if threads := os.environ.get("BLOOD_THREADS"):
            self.marrow_env["BLOOD_THREADS"] = threads

    def run_argv(self, binary, name, port, config, topology):
        if name != "relay":
            return super().run_argv(binary, name, port, config, topology)
        settings = self.run / name / "dingo.yaml"
        settings.write_text(DINGO_YAML)
        argv = [binary, "serve", "--config", settings, "--cardano-config", config,
                "--topology", topology, "--data-dir", self.run / name / "db",
                "--socket-path", self.socket(name), "--bind-addr", "127.0.0.1",
                "--port", str(port), "--metrics-port", str(METRICS_PORT), "--health-port", "0",
                "--local-state-query-view-max-lifetime", f"{self.lifetime}s"]
        self.leases["relay_argv"] = [str(part) for part in argv[1:]]
        return argv

    # Observations

    def pins(self):
        """The views that the relay pins: its snapshot gauge, which has Dingo's labels."""
        connection = http.client.HTTPConnection("127.0.0.1", METRICS_PORT, timeout=5)
        try:
            connection.request("GET", "/metrics")
            body = connection.getresponse().read().decode()
        finally:
            connection.close()
        found = re.search(r"^marrow_snapshots(?:\{[^}]*\})? (\d+)$", body, re.MULTILINE)
        return found and int(found[1])

    def pinned(self, name, count):
        seen = None

        def settled():
            nonlocal seen
            seen = self.pins()
            return seen == count

        self.check(name, self.wait(settled, 10), {"pins": seen, "expected": count})

    def alike(self, name, left, right):
        """Check that each session of `left` got the bytes of the same session of `right`, and
        that no session of either closed."""
        differs = {str(key): found for key in left
                   if (found := probes.different(left[key], right[key]))}
        closed = [str(key) for key in left if "closed" in left[key] or "closed" in right[key]]
        self.check(name, not differs and not closed, {"differ": differs, "closed": closed})

    def acquisitions(self, points):
        """The replies of both relays to acquiring each of `points` and their tips, each on a new
        session."""
        return {node: probes.acquisitions(self.socket(node), self.args.magic, points)
                for node in RELAYS}

    # The relays' chain: the other side's announcements reach them or wait; their own side's
    # wait since the fork. The producers forge on.

    def thaw(self):
        self.unmute(self.far)

    def freeze(self):
        """Stop both relays at one tip."""
        for _ in range(3):
            self.mute(self.far)
            if (self.settle(list(RELAYS), quiet=1.0, limit=15)
                    and self.tip("control") == self.tip("relay")):
                return
            self.thaw()
            self.pause(2)
        self.shape("both relays stop at one tip", False, {n: self.tip(n) for n in RELAYS})

    def advance(self, name, block):
        """Wait until the tips of both relays have at least block number `block`."""
        self.shape(name, self.wait(
            lambda: all(self.chain(n)[-1]["block"] >= block for n in RELAYS), 40),
            {n: self.chain(n)[-1]["block"] for n in RELAYS})

    def expire(self, opened):
        """Wait until the lifetime of every view opened at or before `opened` has ended."""
        self.pause(max(0, opened + self.lifetime + 1 - time.monotonic()))

    # The scenario

    def ledger_questions(self, point):
        """Every era query of the release, with arguments from the control's chain at `point`."""
        accounts = [(0, bytes.fromhex(w["stake"])) for w in self.wallets.values()]
        asked = probes.questions(
            lambda: probes.session(self.socket("control"), self.args.magic, point), accounts)
        missing = probes.refused(self.socket("relay"), self.args.magic, point, asked)
        self.check("Marrow answers every era query on a held view", not missing, missing)
        return [question for question in asked if question[0] not in missing]

    def held_answers(self, views, ledger):
        return {node: {(place, role): ask(view, ledger if role == FULL else ())
                       for (place, role), view in views[node].items()} for node in RELAYS}

    def replaced(self, chain, common, ledger):
        """Views of the old tip, of a block of the old branch and of the fork point, across the
        switch and past their lifetime."""
        points = {"old tip": probes.point_of(chain[-1]),
                  "old branch block": probes.point_of(chain[common + 1]),
                  "fork point": probes.point_of(chain[common - 1])}
        started = time.monotonic()
        views = {node: {(place, role): probes.session(self.socket(node), self.args.magic, point)
                        for place, point in points.items() for role in ROLES} for node in RELAYS}
        opened = time.monotonic()
        before = self.held_answers(views, ledger)
        self.alike("held: Marrow answers as the control before the switch",
                   before["relay"], before["control"])
        self.pinned("each held session of Marrow pins one view", len(views["relay"]))

        self.switch(common, points)

        self.shape("the switch completes within the lifetime of the held views",
                   time.monotonic() - started < self.lifetime - 5, time.monotonic() - started)
        held = self.held_answers(views, ledger)
        elapsed = self.leases["held_answered_after_s"] = round(time.monotonic() - started, 1)
        self.check("the replaced and pruned views are asked within their lifetime",
                   elapsed < self.lifetime, elapsed)
        self.alike("held: before expiry Marrow answers as before the switch",
                   before["relay"], held["relay"])
        self.alike("held: before expiry Marrow answers as the control",
                   held["relay"], held["control"])

        self.expire(opened)
        self.pinned("the lifetime releases every held view", 0)
        ended = [str(key) for key, view in views["relay"].items()
                 if select.select([view.socket], [], [], 0)[0]]
        self.check("expiry alone closes no session", not ended, ended)
        for place in points:
            for role, query in CLOSING.items():
                seen = answer_or_close(views["relay"][place, role], query)
                self.check(f"held {place}: after expiry the {role} query closes the session",
                           seen is None, seen)

        self.renewals(views, before, points, "after expiry")

    def switch(self, common, points):
        """Switch both relays to the longer branch, which replaces the old tip and a block of the
        old branch of `points`, not the fork point."""
        branch = self.hashes(self.far[0])[common]  # the first block of the other branch
        self.heal()
        self.require("Marrow and the control switch to the longer branch",
                     self.wait(lambda: all(branch in self.hashes(n) for n in RELAYS), 30),
                     {n: self.tip(n) for n in RELAYS})
        self.advance("the live tip advances past the switch", self.chain("control")[-1]["block"] + 2)
        self.freeze()
        found = self.acquisitions(list(points.items()))
        self.thaw()
        on_chain = {place: point[1].hex() in self.hashes("relay")
                    for place, point in points.items()}
        self.check("the switch replaces the old tip and old branch block, not the fork point",
                   on_chain == {"old tip": False, "old branch block": False, "fork point": True},
                   on_chain)
        self.check("both relays refuse to acquire the replaced and pruned blocks, alike",
                   found["relay"] == found["control"]
                   and all(found["relay"][place][0] != ACQUIRED for place in points), found)
        self.leases["refusals"] = {place: found["relay"][place][0] for place in points}

    def renewals(self, views, before, points, when):
        """MsgReAcquire, a failed one and MsgRelease on the views of `points`, as on the control;
        then every session closes and pins nothing."""
        self.freeze()
        for place, point in points.items():
            # MsgReAcquire [9] of the volatile tip and [6] of the gone block, MsgRelease [5],
            # MsgAcquire [8] of the volatile tip.
            for role, messages, acquired, label in (
                    ("reacquire tip", ([9],), [True], "MsgReAcquire of the tip"),
                    ("reacquire point", ([6, point], [8]), [False, True],
                     "a failed MsgReAcquire of the gone block, then MsgAcquire,"),
                    ("release", ([5], [8]), [True], "MsgRelease, then MsgAcquire,")):
                found = {node: replies(views[node][place, role], messages) for node in RELAYS}
                sent, answers = found["relay"]
                self.check(f"held {place}: {when} {label} works as on the control",
                           found["relay"] == found["control"] and "closed" not in answers
                           and [reply == ACQUIRED for reply in sent] == acquired
                           and answers["chain point"]
                           != before["relay"][place, role]["chain point"], found)
        self.thaw()
        for node in RELAYS:
            for view in views[node].values():
                view.socket.close()
        self.pinned("closed sessions pin nothing", 0)

    def retained(self, ledger):
        """Views of a block that stays on the chain, past their lifetime while the live tip
        advances; then the block is pruned and their new lifetime ends."""
        self.freeze()
        chain = self.chain("control")
        block, tip = chain[-2], chain[-1]["block"]
        point = probes.point_of(block)
        roles = (*CLOSING, "reacquire point")
        views = {node: {role: probes.session(self.socket(node), self.args.magic, point)
                        for role in roles} for node in RELAYS}
        opened = time.monotonic()

        def answers(node, names):
            return {role: ask(views[node][role], ledger if role == FULL else [CHAIN_DEP])
                    for role in names}

        before = {node: answers(node, roles) for node in RELAYS}
        self.alike("retained: Marrow answers as the control", before["relay"], before["control"])
        self.thaw()
        self.advance("the live tip advances past the retained block", tip + 1)
        self.freeze()
        found = self.acquisitions([("retained", point)])
        self.shape("the retained block is still acquirable",
                   all(found[n]["retained"][0] == ACQUIRED for n in RELAYS), found)
        self.check("the live tip of both relays has moved on from the retained block",
                   found["relay"] == found["control"]
                   and found["relay"]["volatile"][1] != found["relay"]["retained"][1], found)

        self.expire(opened)
        self.pinned("the lifetime releases the views of the retained block", 0)
        reopened = time.monotonic()
        asked = {role: before["relay"][role] for role in CLOSING}
        after = answers("relay", CLOSING)
        self.alike("retained: after expiry every answer is byte identical, at a moved tip",
                   asked, after)
        self.alike("retained: after expiry Marrow answers as the control",
                   after, answers("control", CLOSING))
        found = {node: replies(views[node]["reacquire point"], ([6, point],)) for node in RELAYS}
        self.check("retained: after expiry MsgReAcquire holds the block again, as on the control",
                   found["relay"] == found["control"]
                   == ([ACQUIRED], before["relay"]["reacquire point"]), found)
        self.pinned("each retained session pins its view again", len(roles))
        renewed = time.monotonic()  # no view was opened again after this

        self.thaw()
        self.advance("the retained block is pruned", block["block"] + self.args.k + 1)
        self.freeze()
        found = self.acquisitions([("retained", point)])
        self.thaw()
        self.check("both relays refuse to acquire the pruned block, alike",
                   found["relay"] == found["control"]
                   and found["relay"]["retained"][0] != ACQUIRED, found)
        self.shape("the block is pruned within the new lifetime",
                   time.monotonic() - reopened < self.lifetime - 5, time.monotonic() - reopened)
        self.alike("retained: within the new lifetime the pruned block is answered as before",
                   asked, answers("relay", CLOSING))
        self.expire(renewed)
        self.pinned("the new lifetime releases the views of the pruned block", 0)
        for role, query in CLOSING.items():
            seen = answer_or_close(views["relay"][role], query)
            self.check(f"pruned: after the new lifetime the {role} query closes the session",
                       seen is None, seen)

    def check_views(self, chain, common, ledger):
        self.replaced(chain, common, ledger)
        self.retained(ledger)

    def drive(self):
        self.prepare_wallets()
        chain, _, common = self.diverge()
        # From here on only the sessions below pin views.
        for sampler in self.samplers.values():
            sampler.stop()
        agreement = self.results["sampler"] = probes.agreement(self.samplers["relay"],
                                                              self.samplers["control"])
        self.check("through the fork every point both showed is answered alike, and none two ways",
                   not agreement["different_points"] and not agreement["torn"]
                   and agreement["common_points"] >= 3, agreement)
        ledger = self.ledger_questions(probes.point_of(chain[-1]))
        self.leases["era_queries"] = len(ledger)
        self.check_views(chain, common, ledger)


class Kept(Leases):
    """The relay as `marrow run`: a view lasts until its session gives it up, also once its block
    is off the chain or pruned."""

    def run_argv(self, binary, name, port, config, topology):
        argv = forkproof.Fork.run_argv(self, binary, name, port, config, topology)
        if name == "relay":
            # The snapshot gauge of the relay.
            document = json.loads(config.read_text())
            document["TraceOptions"][""]["backends"].append(f"PrometheusSimple 127.0.0.1 {METRICS_PORT}")
            metered = config.with_name("relay-metrics.json")
            metered.write_text(json.dumps(document))
            argv[argv.index("--config") + 1] = metered
            self.leases["relay_argv"] = [str(part) for part in argv[1:]]
        return argv

    def check_views(self, chain, common, ledger):
        points = {"old tip": probes.point_of(chain[-1]),
                  "old branch block": probes.point_of(chain[common + 1]),
                  "fork point": probes.point_of(chain[common - 1])}
        views = {node: {(place, role): probes.session(self.socket(node), self.args.magic, point)
                        for place, point in points.items() for role in ROLES} for node in RELAYS}
        before = self.held_answers(views, ledger)
        self.alike("kept: Marrow answers as the control before the switch",
                   before["relay"], before["control"])
        self.pinned("each held session of Marrow pins one view", len(views["relay"]))
        self.switch(common, points)
        held = self.held_answers(views, ledger)
        self.alike("kept: after the switch Marrow answers as before", before["relay"], held["relay"])

        self.advance("the held blocks are pruned", chain[-1]["block"] + self.args.k + 1)
        self.freeze()
        found = self.acquisitions(list(points.items()))
        self.thaw()
        self.check("both relays refuse to acquire the pruned blocks, alike",
                   found["relay"] == found["control"]
                   and all(found["relay"][place][0] != ACQUIRED for place in points), found)
        later = self.held_answers(views, ledger)
        self.alike("kept: once the blocks are pruned Marrow answers as before",
                   before["relay"], later["relay"])
        self.alike("kept: once the blocks are pruned Marrow answers as the control",
                   later["relay"], later["control"])
        self.pinned("each held session still pins its view", len(views["relay"]))
        self.renewals(views, before, points, "after the pruning")


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--marrow", type=Path, required=True,
                        help="marrow binary or release prefix")
    parser.add_argument("--mode", choices=("serve", "run"), default="serve",
                        help="the relay: `marrow serve` with the lifetime, or `marrow run`")
    parser.add_argument("--lifetime", type=int, default=LIFETIME,
                        help="--local-state-query-view-max-lifetime of the relay in seconds")
    parser.add_argument("--keep", type=Path, help="keep the report and logs in DIR")
    args = parser.parse_args(argv)
    if args.lifetime < 20:
        parser.error("--lifetime must be at least 20 s: the switch happens within it")
    return args


def main(argv):
    args = parse_args(argv)
    scenario = forkproof.parse_args(["--marrow", str(args.marrow),
                                     *(["--keep", str(args.keep)] if args.keep else [])])
    if cluster.MOUNT_MARK in os.environ:
        run = Path(os.environ.pop(cluster.MOUNT_MARK))
        checks = Kept if args.mode == "run" else Leases
        return forkproof.inside(scenario, run, functools.partial(checks, lifetime=args.lifetime))
    cluster.pinned_inputs()  # fetches the inputs once, while there is still a network
    if subprocess.run([*cluster.UNSHARE, "true"]).returncode:
        cluster.log("cannot make private user, network, mount and pid namespaces")
        return 125
    mount = tempfile.mkdtemp(prefix="marrow-leases.")
    try:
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
