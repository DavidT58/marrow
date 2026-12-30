#!/usr/bin/env python3
"""Two long branches in Genesis mode, past k + lookahead headers, through the whole relay.

    contested.py --relay marrow --marrow PATH [--lookahead N] [--k K] [--f F] [--slot S]
    contested.py --relay stock

In private namespaces (as cluster.py), the stock cardano-node 11.2.4 forges a synthetic
Conway chain with five equal pools. Producer a holds three pools, producer b two. They
share a prefix; then the link between them is cut, and each forges its own branch through
the whole Genesis window of 3k/f slots after the fork. Both stop and restart as
non-producing nodes that serve their branch.

The subject starts empty in Genesis mode with both as its only trusted roots. The denser
branch's headers past the fork are held until the subject took the sparser branch up to the
Limit on Eagerness, fork + k; then they pass. Both branches have more than k + lookahead
blocks in the window, so the density rule can only choose when the subject asks past its
header limit: it must disconnect the sparser peer and take the whole denser branch.
--lookahead must match the actual build. The defaults exercise the release's
1024 headers of lookahead and k=2160. For a short test of a build with two
headers of lookahead, use --k 20 --lookahead 2 --slot 0.5 --f 0.8.
With --jumping, let the sparser peer supply the first headers and require the other
peer to report a missed intersection and return to the fork. Both peers are present
before the subject sees any part of either branch. --observe-late S measures a late
decision for another S seconds, without turning a timeout into a passing result.
--save-branches DIR saves only the four genesis files and the public block databases.
--use-branches DIR uses copies of those branches. Use the same chain settings.

--ledger-peers gives the subject no trusted root: its only peers are the big ledger pools of a
local snapshot. Each of five proxies before each producer is one pool; as in a node's snapshot,
the listed pools together hold the top 90% of the stake, in equal shares here.
The two chains, their keys and the protocol are real; the stake and the relay addresses of
the snapshot are made up. First two proxies of each producer are reachable, four in all, one
below MinBigLedgerPeersForTrustedState: the subject must stop at block k although both
branches are offered. Then all open: it must take the whole denser branch and drop the
sparser peers. A dropped sparse peer stays unreachable unless --keep-sparse-online is set.
With that option the relay can reconnect to any of them. The time limit stays the same.
ChainSync jumping is off.

stdout: one JSON report. Exit status: 0 the subject took the denser branch, 1 it did not,
125 the harness failed (also when the schedule gave no decisive fork: run it again).
"""

import argparse
import ctypes
import json
import math
import os
import signal
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "state"))
import cluster  # noqa: E402  the pinned releases, the stock nodes and the Marrow release
import peers  # noqa: E402
import n2c  # noqa: E402

cluster.NODE_RELEASE, cluster.APEX_PROFILE = "11.2.4", "cardano-preprod"
POOLS = {"a": (1, 2, 3), "b": (4, 5)}
PORT = {"relay": 3000, "a": 3001, "b": 3002}
PRODUCER_LINK = {"a": 4001, "b": 4002}  # the other producer dials this to reach the key
SUBJECT_LINK = {"a": 5001, "b": 5002}
HOLD = 8  # seconds at most; a ChainSync reply times out after 10 s
TAKE = 30  # seconds for the subject's ledger to take the denser branch
FOLLOW = 120  # the independent downstream issues one request per header
SERVE = 300  # seconds for a producer to replay its saved branch and serve it
ENDPOINTS = 5  # --ledger-peers: proxies before each producer, one snapshot pool each
REACHABLE = 2  # of them open at first: 4 big ledger peers, Genesis requires 5
SETTLE = 10  # seconds at one block that show the subject stopped there
STOP = 300  # seconds for the subject to reach that block; a loaded host is slow
REJOIN = 600  # seconds to dial the other proxies again (up to 160 s backoff) and take the branch


def place(positions, fork, point):
    """Where the selected block `point` is: its blocks past the fork and its branch."""
    offset, role = positions.get(point, (-fork, "origin" if point is None else "another chain"))
    return {"past_fork": offset, "on": role, "hash": point}


class BranchGate(peers.Gate):
    """Observe complete ChainSync replies, including the search for the common point."""

    blocked_at = None

    def __init__(self):
        super().__init__()
        self.found = []
        self.misses = 0

    def __call__(self, protocol, message):
        if protocol == peers.REMOTE_CHAIN_SYNC:
            if message.startswith(b"\x83\x05"):  # MsgIntersectFound
                _, point, _ = peers.decode(message)[0]
                self.found.append(point[1].hex() if point else None)
            elif message.startswith(b"\x82\x06"):  # MsgIntersectNotFound
                self.misses += 1
        result = super().__call__(protocol, message)
        if result is peers.HOLD and self.blocked_at is None:
            self.blocked_at = time.monotonic()
        return result


class Contested(cluster.Cluster):
    snapshot = None  # --ledger-peers: the peer snapshot that replaces the subject's roots

    def make_genesis(self):
        args, out = self.args, self.run / "testnet"
        self.start = int(time.time()) + 10
        start = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.start))
        self.cli("conway", "genesis", "create-testnet-data", "--pools", 5,
                 "--transient-stake-delegators", 10, "--utxo-keys", 1,
                 "--testnet-magic", args.magic, "--total-supply", cluster.TOTAL_SUPPLY,
                 "--delegated-supply", cluster.DELEGATED_SUPPLY, "--start-time", start,
                 "--out-dir", out)
        shelley = json.loads((out / "shelley-genesis.json").read_bytes())
        shelley.update(securityParam=args.k, activeSlotsCoeff=args.f, epochLength=args.epoch,
                       slotLength=args.slot, systemStart=start)
        shelley["protocolParams"].update(protocolVersion={"major": 10, "minor": 0},
                                         poolDeposit=500_000_000)
        byron = json.loads((out / "byron-genesis.json").read_bytes())
        byron["protocolConsts"]["k"] = args.k
        byron["startTime"] = self.start
        self.config.mkdir()
        self.genesis = {}
        for era, content in (("byron", json.dumps(byron).encode()),
                             ("shelley", json.dumps(shelley).encode()),
                             # Keep cost models and voting thresholds fixed between trials.
                             ("alonzo", self.apex["alonzo"].read_bytes()),
                             ("conway", self.apex["conway"].read_bytes())):
            path = self.config / f"{era}-genesis.json"
            path.write_bytes(content)
            digest = (self.cli("byron", "genesis", "print-genesis-hash", "--genesis-json", path)
                      if era == "byron" else
                      self.cli("hash", "genesis-file", "--genesis", path)).strip()
            self.genesis[era] = (path, digest)

    def node_config(self, initiator_only):
        config = super().node_config(initiator_only)
        config["ConsensusMode"] = self.mode
        if self.mode == "GenesisMode" and not self.args.jumping:
            # Read both header streams to exercise the candidate limit itself.
            config["LowLevelGenesisOptions"] = {"EnableCSJ": False}
        elif self.mode == "GenesisMode" and self.args.jump_size:
            config["LowLevelGenesisOptions"] = {"EnableCSJ": True, "CSJJumpSize": self.args.jump_size}
        return config

    def manifest(self):
        manifest = super().manifest()
        manifest["profiles"][0]["consensus_mode"] = self.mode
        return manifest

    def write_node(self, name, ports, initiator_only=False):
        config, topology = super().write_node(name, ports, initiator_only)
        if name == "relay" and self.snapshot:
            topology.write_text(json.dumps({
                "localRoots": [], "publicRoots": [], "bootstrapPeers": None,
                "useLedgerAfterSlot": 0, "peerSnapshotFile": str(self.snapshot)}) + "\n")
        return config, topology

    def bulk_keys(self, name):
        keys = [[json.loads((self.run / f"testnet/pools-keys/pool{i}" / file).read_bytes())
                 for file in ("opcert.cert", "vrf.skey", "kes.skey")] for i in POOLS[name]]
        path = self.run / f"{name}-keys.json"
        path.write_text(json.dumps(keys))
        return path

    def observer(self, name):
        observer = peers.Observer(name, ("127.0.0.1", PORT[name]), self.args.magic)
        self.observers[name] = observer
        observer.start()
        return observer

    def slot_now(self):
        return (time.time() - self.start) / self.args.slot

    def forge(self):
        """Producers a and b: a common prefix, then two branches past the window."""
        args = self.args
        links = [peers.Link(PRODUCER_LINK[n], PORT[n], args.delay) for n in POOLS]
        for name, other in (("a", "b"), ("b", "a")):
            self.stock_node(name, PORT[name], [PRODUCER_LINK[other]],
                            ["--bulk-credentials-file", self.bulk_keys(name)])
        for name in POOLS:
            self.nodes[name].start()
        a, b = (self.observer(name) for name in POOLS)
        prefix = args.k + 4
        ready = self.wait(lambda: cluster.common_prefix(a.snapshot(), b.snapshot()) >= prefix,
                          60 + 4 * prefix * args.slot / args.f)
        if not ready:
            raise cluster.Failure("the producers did not build a common prefix")
        for link in links:
            link.down()
        cut = self.slot_now()
        cluster.log(f"cut the producers apart at slot {cut:.0f}")
        self.pause((args.window + 5) * args.slot)
        seen = {name: len(self.observers[name].snapshot()) for name in POOLS}
        for name in POOLS:
            self.observers.pop(name).stop()
            self.nodes[name].stop()
            self.nodes[name].argv = self.nodes[name].argv[:-2]  # remove the bulk credentials
        return seen

    def settings(self):
        return {k: getattr(self.args, k) for k in ("k", "epoch", "slot", "f", "magic")}

    def save_branches(self, folder, seen):
        # Both producers are stopped. Never take a copy of their credentials,
        # transaction files or snapshots. Rebuild ledger state from the blocks.
        folder.mkdir(mode=0o700, parents=True)
        for path, _ in self.genesis.values():
            shutil.copyfile(path, folder / path.name)
        for name in POOLS:
            for part in ("immutable", "volatile"):
                shutil.copytree(self.run / name / "db" / part, folder / name / part)
        (folder / "chains.json").write_text(json.dumps({
            "settings": self.settings(), "seen": seen,
            "hashes": {era: digest for era, (_, digest) in self.genesis.items()}}))

    def use_branches(self, folder):
        seed = json.loads((folder / "chains.json").read_bytes())
        if seed["settings"] != self.settings():
            raise cluster.Failure(f"the branch settings differ: {seed['settings']}")
        self.config.mkdir()
        self.genesis = {}
        for era in ("byron", "shelley", "alonzo", "conway"):
            path = self.config / f"{era}-genesis.json"
            shutil.copyfile(folder / path.name, path)
            self.genesis[era] = (path, seed["hashes"][era])
        for name in POOLS:
            self.stock_node(name, PORT[name], [])
            for part in ("immutable", "volatile"):
                shutil.copytree(folder / name / part, self.run / name / "db" / part)
            (self.run / name / "db" / "protocolMagicId").write_text(str(self.args.magic))
        return seed["seen"]

    def listening(self, name, port):
        """A saved branch replays its ledger before its node listens: on a loaded host that
        takes longer than the 30 s of one wait."""
        deadline = time.monotonic() + SERVE
        while True:
            try:
                return super().listening(name, port)
            except cluster.NodeExit:
                raise
            except cluster.Failure:
                if time.monotonic() > deadline:
                    raise

    def serve(self, seen):
        """Restart both producers as non-producing nodes; their chains from origin."""
        for name in POOLS:
            node = self.nodes[name]
            (self.config / f"{name}-topology.json").write_text(json.dumps(
                {"localRoots": [], "publicRoots": [], "bootstrapPeers": None,
                 "useLedgerAfterSlot": -1}) + "\n")
            node.start()
        for name in POOLS:
            self.listening(name, PORT[name])
        chains = {}
        for name in POOLS:
            observer, stable = self.observer(name), [0, time.monotonic()]

            def whole():
                height = len(observer.snapshot())
                if height != stable[0]:
                    stable[:] = height, time.monotonic()
                return height >= seen[name] and time.monotonic() - stable[1] > 1.5
            if not self.wait(whole, SERVE):
                raise cluster.Failure(f"{name} does not serve its whole chain")
            chains[name] = observer.snapshot()
            self.observers.pop(name).stop()
        return chains

    def start_subject(self):
        self.mode = "GenesisMode"
        roots = list(SUBJECT_LINK.values())
        if self.args.relay == "stock":
            self.stock_node("relay", PORT["relay"], roots)
        else:
            self.prepare_marrow()
            config, topology = self.write_node("relay", roots)
            argv = self.run_argv(self.marrow_bin, "relay", PORT["relay"], config, topology)
            self.nodes["relay"] = cluster.Node("relay", self.run / "relay", argv, self.marrow_env)
            self.write_manifest()
            checked = self.marrow("check-config", "--topology", topology)
            if checked["status"]:
                raise cluster.Failure(f"check-config: {checked['error']}")
        self.nodes["relay"].start()
        self.listening("relay", PORT["relay"])
        return self.observer("relay")

    def tip(self):
        """The hash of the block that the subject's ledger holds, None at the origin; False while
        its socket does not answer."""
        try:
            with n2c.Client(self.socket("relay"), self.args.magic, timeout=5) as client:
                point = n2c.decode(client.query([3]))
        except (FileNotFoundError, ConnectionRefusedError):
            return False
        return point[1].hex() if point else None

    def contest(self, chains):
        """(report, fork height, dense producer, sparse producer, positions) of the branches.
        `positions` maps a hash to its blocks past the fork and its branch. Fails without a
        decisive fork past the header limit."""
        args = self.args
        fork = cluster.common_prefix(chains["a"], chains["b"])
        if not fork:
            raise cluster.Failure("the branches share no block")
        end = chains["a"][fork - 1]["slot"] + 1 + args.window
        in_window = {n: sum(b["slot"] < end for b in chains[n][fork:]) for n in POOLS}
        dense, sparse = sorted(POOLS, key=in_window.get, reverse=True)
        cap = args.k + args.lookahead
        report = {
            "fork": {"height": fork, "slot": chains["a"][fork - 1]["slot"], "window_end": end},
            "header_limit_past_fork": cap,
            "branches": {role: {"producer": n, "blocks": len(chains[n]) - fork,
                                "in_window": in_window[n]}
                         for role, n in (("dense", dense), ("sparse", sparse))},
        }
        cluster.log(f"fork at height {fork}: in the window {in_window}, limit {cap}")
        if in_window[sparse] <= cap or in_window[dense] <= in_window[sparse]:
            raise cluster.Failure(f"no decisive fork past the header limit {cap}: {in_window}")
        positions = {b["hash"]: (i + 1 - fork, role if i >= fork else "common prefix")
                     for role, n in (("dense", dense), ("sparse", sparse))
                     for i, b in enumerate(chains[n])}
        return report, fork, dense, sparse, positions

    def exercise(self, chains):
        args = self.args
        report, fork, dense, sparse, positions = self.contest(chains)
        gates = {name: BranchGate() for name in POOLS}
        common = {b["hash"] for b in chains[dense][:fork]}
        gates[dense].headers = common
        links = {name: peers.MessageLink(SUBJECT_LINK[name], PORT[name], args.delay,
                                         gates[name], True) for name in POOLS}
        if args.jumping:
            # Elect the sparse source first. Let neither producer cross the fork
            # until the relay has begun ChainSync on the second connection.
            links[dense].rule = lambda stream, _: stream == 0
            gates[sparse].headers = common
        subject = self.start_subject()
        if args.jumping:
            if not self.wait(lambda: gates[sparse].announced, 5):
                raise cluster.Failure("the sparser peer did not send the first header")
            links[dense].deliver()
            if not self.wait(lambda: gates[dense].found, 5):
                raise cluster.Failure("the denser peer did not start ChainSync")
            gates[sparse].headers = None
            links[sparse].release()

        # A serial downstream can lag thousands of blocks. Time the selection
        # at the node socket, and separately require the entire downstream chain.
        latest = None

        def selected(want):
            nonlocal latest
            if (point := self.tip()) is False:
                return False
            latest = point
            return latest == want

        def tip_report(seconds):
            return {**place(positions, fork, latest), "seconds": round(seconds, 2)}

        began = time.monotonic()
        boundary = chains[sparse][fork + args.k - 1]["hash"]
        # The reply deadline starts when there is a reply to hold. Do not
        # spend it on the common prefix or the initial intersection search.
        def reached_or_held():
            if selected(boundary):
                return "reached"
            since = gates[dense].blocked_at
            if since is not None and time.monotonic() - since >= HOLD:
                return "release"
            return None

        held = self.wait(reached_or_held, TAKE) == "reached"
        report["before_release"] = tip_report(time.monotonic() - began)
        if gates[dense].blocked_at is not None:
            report["header_hold_s"] = round(time.monotonic() - gates[dense].blocked_at, 2)
        gates[dense].headers = None
        links[dense].release()
        released = time.monotonic()
        tip = chains[dense][-1]["hash"]
        taken = self.wait(lambda: selected(tip), TAKE)
        report["after_release"] = tip_report(time.monotonic() - released)
        reached = taken
        if not taken and args.observe_late > 0:
            reached = self.wait(lambda: selected(tip), args.observe_late)
            report["late_observation"] = tip_report(time.monotonic() - released)
        followed = self.wait(lambda: subject.snapshot()[-1:] == chains[dense][-1:], FOLLOW) if reached else False
        report["reader_s"] = round(time.monotonic() - released, 2) if followed else None
        report["fetch_messages"] = {role: gates[n].fetches for role, n in (("dense", dense), ("sparse", sparse))}
        report["connections"] = {role: len(links[n].opened) for role, n in (("dense", dense), ("sparse", sparse))}
        self.pause(3)
        report["headers_past_fork"] = {role: len(gates[n].announced - common)
                                       for role, n in (("dense", dense), ("sparse", sparse))}
        lines = self.nodes["relay"].log.read_text(errors="replace").splitlines()
        report["subject_log"] = [line[:300] for line in lines
                                 if "DensityTooLow" in line or "disconnect" in line][:8]
        report["checks"] = {
            "the subject first took the sparser branch up to fork + k": bool(held),
            f"the subject took the whole denser branch within {TAKE} s": bool(taken),
            "the subject holds the winning tip": bool(reached) and selected(tip),
            "the downstream serves the whole winning branch": bool(followed) and subject.snapshot() == chains[dense],
        }
        if args.jumping:
            gate = gates[dense]
            report["intersection_replies"] = {"found": len(gate.found), "missed": gate.misses}
            report["checks"]["the denser peer disputed a jump and found the fork"] = (
                gate.misses > 0 and chains[dense][fork - 1]["hash"] in gate.found)
        report["pass"] = all(report["checks"].values())
        return report

    def write_snapshot(self, point, links):
        """A big ledger peer snapshot at `point` of one synthetic pool for each proxy. As in a
        node's snapshot, the pools hold the top 90% of the stake; each has the same share."""
        ports = [link.server.getsockname()[1] for group in links.values() for link in group]
        share = 0.9 / len(ports)
        pools = [{"accumulatedStake": (i + 1) * share, "relativeStake": share,
                  "relays": [{"address": "127.0.0.1", "port": port}]} for i, port in enumerate(ports)]
        path = self.config / "relay-peers.json"
        path.write_text(json.dumps({
            "NodeToClientVersion": 23, "NetworkMagic": self.args.magic, "bigLedgerPools": pools,
            "Point": {"blockPointSlot": point["slot"], "blockPointHash": point["hash"]}}) + "\n")
        return path

    def exercise_ledger_peers(self, chains):
        args = self.args
        report, fork, dense, sparse, positions = self.contest(chains)
        if fork <= args.k:
            raise cluster.Failure(f"the fork at height {fork} is not past k={args.k}")
        gates = {name: BranchGate() for name in POOLS}
        links = {name: [peers.MessageLink(0, PORT[name], args.delay, gates[name], True)
                        for _ in range(ENDPOINTS)] for name in POOLS}
        closed = [link for group in links.values() for link in group[REACHABLE:]]
        for link in closed:
            link.down()
        self.snapshot = self.write_snapshot(chains[dense][-1], links)
        subject = self.start_subject()
        common = {b["hash"] for b in chains[dense][:fork]}

        def by_branch(value):
            return {role: value(n) for role, n in (("dense", dense), ("sparse", sparse))}

        queries = {"slowest_s": 0.0, "timeouts": 0}

        def tip():
            began = time.monotonic()
            try:
                return self.tip()
            except TimeoutError:
                queries["timeouts"] += 1
                return False
            finally:
                queries["slowest_s"] = max(queries["slowest_s"], round(time.monotonic() - began, 2))

        # Below the threshold: the Limit on Eagerness stays at the origin, k blocks below it.
        stable, highest = [None, 0.0], 0

        def stopped():
            nonlocal highest
            if (point := tip()) is False:
                return False
            height = positions[point][0] + fork if point else 0
            highest = max(highest, height)
            if point != stable[0] or height < args.k - 10:
                stable[:] = point, time.monotonic()
                return False
            return (time.monotonic() - stable[1] >= SETTLE
                    and all(chains[n][fork]["hash"] in gates[n].announced
                            and all(link.live for link in links[n][:REACHABLE]) for n in POOLS))

        began = time.monotonic()
        held = self.wait(stopped, STOP)
        report["below_threshold"] = {
            **place(positions, fork, stable[0]), "highest_height": highest,
            "seconds": round(time.monotonic() - began, 2),
            "open_connections": by_branch(lambda n: sum(len(link.live) for link in links[n])),
            "headers_past_fork": by_branch(lambda n: len(gates[n].announced - common))}

        for link in closed:
            link.up()
        raised = time.monotonic()
        final = chains[dense][-1]["hash"]

        def taken_over():
            if not args.keep_sparse_online:
                for link in links[sparse]:
                    if link.opened and not link.live:
                        link.down()
            return tip() == final

        taken = self.wait(taken_over, REJOIN)
        report["threshold_met"] = {**place(positions, fork, tip() or None),
                                   "seconds": round(time.monotonic() - raised, 2)}
        followed = taken and self.wait(lambda: subject.snapshot()[-1:] == chains[dense][-1:], FOLLOW)
        report["reader_s"] = round(time.monotonic() - raised, 2) if followed else None
        self.pause(3)
        with subject.lock:
            seen = list(subject.blocks)
        past = max((positions[h][0] for h in seen if h in positions and positions[h][1] == "sparse"),
                   default=0)
        report["sparse_blocks_past_fork_seen_on_the_subject"] = past
        report["connections"] = by_branch(lambda n: [len(link.opened) for link in links[n]])
        report["fetch_messages"] = by_branch(lambda n: gates[n].fetches)
        report["local_queries"] = queries
        lines = self.nodes["relay"].log.read_text(errors="replace").splitlines()
        report["subject_log"] = [line[:300] for line in lines if "DensityTooLow" in line][:8]
        report["checks"] = {
            "below 5 big ledger peers the subject stopped at block k with both branches offered":
                bool(held) and highest <= args.k,
            f"with them the subject took the whole denser branch within {REJOIN} s":
                bool(taken) and tip() == final,
            "the subject did not take the sparser branch past fork + k": past <= args.k,
            "the subject dropped the sparser peers that it had and kept the denser ones": (
                all(len(link.opened) > len(link.live) for link in links[sparse][:REACHABLE])
                and all(len(link.opened) == len(link.live) == 1 for link in links[dense][:REACHABLE])),
            "the downstream serves the whole winning branch":
                bool(followed) and subject.snapshot() == chains[dense],
        }
        report["pass"] = all(report["checks"].values())
        return report

    def close(self):
        if "relay" in self.nodes:  # before the servers: it must not follow one of them alone
            self.nodes["relay"].stop()
        super().close()

    def execute(self):
        self.mode = "PraosMode"
        if self.args.use_branches:
            seen = self.use_branches(self.args.use_branches)
        else:
            self.make_genesis()
            seen = self.forge()
            if self.args.save_branches:
                self.save_branches(self.args.save_branches, seen)
        chains = self.serve(seen)
        return self.exercise_ledger_peers(chains) if self.args.ledger_peers else self.exercise(chains)


def inside(args, run):
    """Runs in the private namespaces."""
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.mount(b"tmpfs", os.fsencode(run), b"tmpfs", 0, b"mode=700,size=4g"):
        raise cluster.Failure(f"cannot mount a tmpfs: {os.strerror(ctypes.get_errno())}")
    libc.prctl(47, 4, 0, 0, 0)  # PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL
    os.umask(0o077)  # the node refuses keys that others can read
    test = Contested(args, run, *cluster.pinned_inputs())
    header = {"subject": args.relay, "node": f"cardano-node {cluster.NODE_RELEASE}",
              "k": args.k, "f": args.f, "slot_s": args.slot, "window_slots": args.window,
              "lookahead": args.lookahead, "jumping": args.jumping, "jump_slots": args.jump_size,
              "ledger_peers": args.ledger_peers, "keep_sparse_online": args.keep_sparse_online}
    report, status = {}, 125
    try:
        report = test.execute()
        status = 0 if report["pass"] else 1
    except (cluster.Failure, OSError, subprocess.SubprocessError, ValueError, KeyError) as error:
        report = {"error": f"{type(error).__name__}: {error}"}
        cluster.log(report["error"])
        test.log_tails()
    finally:
        test.close()
    report = {"harness": header, **report}
    if args.keep and test.config.is_dir():
        test.keep(args.keep.resolve(), report)
    print(json.dumps(report, indent=1), flush=True)
    return status


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--relay", choices=("stock", "marrow"), default="marrow",
                        help="the subject under test")
    parser.add_argument("--marrow", type=Path, help="marrow binary or release prefix")
    parser.add_argument("--lookahead", type=int, default=1024,
                        help="header lookahead of the --marrow build (default 1024)")
    parser.add_argument("--k", type=int, default=2160, help="security parameter")
    parser.add_argument("--f", type=float, default=0.9, help="active slots coefficient")
    parser.add_argument("--slot", type=float, default=0.2, help="slot length in seconds")
    parser.add_argument("--delay", type=float, default=0.002, help="one-way link delay")
    parser.add_argument("--magic", type=int, default=4243)
    parser.add_argument("--jumping", action="store_true", help="test ChainSync jumping across the fork")
    parser.add_argument("--jump-size", type=int, help="select a jump interval in slots for --jumping")
    parser.add_argument("--ledger-peers", action="store_true",
                        help="no trusted root: ledger peers of a snapshot, below then at the threshold")
    parser.add_argument("--keep-sparse-online", action="store_true",
                        help="let the subject reconnect to dropped ledger peers on the sparse branch")
    parser.add_argument("--observe-late", type=int, default=0,
                        help="diagnostic seconds to follow a slow switch after the test deadline")
    parser.add_argument("--keep", type=Path, help="copy public files, logs and report to DIR")
    stored = parser.add_mutually_exclusive_group()
    stored.add_argument("--save-branches", type=Path, help="save the frozen branches to a new private directory")
    stored.add_argument("--use-branches", type=Path, help="reuse closed lab branches and their genesis files")
    args = parser.parse_args(argv)
    if args.relay == "marrow" and not args.marrow:
        parser.error("--relay marrow needs --marrow")
    if args.magic in cluster.PUBLIC_MAGICS:
        parser.error("use a private network magic")
    if args.k < 1 or not 0 < args.f < 1 or args.slot <= 0 or args.delay < 0 or args.lookahead < 0:
        parser.error("need positive k and slot, f between 0 and 1, and nonnegative delay and lookahead")
    if args.observe_late < 0:
        parser.error("--observe-late must not be negative")
    if args.jump_size is not None and (not args.jumping or args.jump_size <= 0):
        parser.error("--jump-size requires --jumping and a positive number of slots")
    if args.ledger_peers and (args.jumping or args.observe_late):
        parser.error("--jumping and --observe-late do not apply to --ledger-peers")
    if args.keep_sparse_online and not args.ledger_peers:
        parser.error("--keep-sparse-online needs --ledger-peers")
    args.window = math.ceil(3 * args.k / args.f)
    # Keep the entire fork in one epoch, including the common prefix and the
    # period after the split in which the two groups forge independently.
    args.producers, args.conway_epoch, args.epoch = 5, 0, max(10_000, 4 * args.window)
    return args


def main(argv):
    args = parse_args(argv)
    if cluster.MOUNT_MARK in os.environ:
        return inside(args, Path(os.environ.pop(cluster.MOUNT_MARK)))
    cluster.pinned_inputs()  # fetches the inputs once, while there is still a network
    mount = tempfile.mkdtemp(prefix="marrow-contested.")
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
