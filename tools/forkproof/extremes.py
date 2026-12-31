#!/usr/bin/env python3
"""The requests of tests/local_extremes.py on a private Conway network, where the Conway queries
have answers: `marrow run` as the relay of three stock producers, cardano-node 10.5.3 as the
control.

    extremes.py --marrow PATH [--only REGEX] [--keep DIR]

PATH as for forkproof.py: a marrow binary or a release prefix with bin/marrow and lib/. The
network grows past 2k blocks, then the announcements of the producers are held, so that both
relays answer from one tip and one immutable tip. Exit status as forkproof.py.
"""

import argparse
import functools
import os
import re
import signal
import subprocess
import sys
import tempfile
from pathlib import Path

import forkproof  # its probes import puts tools/cluster on the path

import cluster  # noqa: E402
import probes  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import local_extremes  # noqa: E402

RELAYS = forkproof.RELAYS


class Extremes(forkproof.Fork):
    """forkproof.Fork without its branches: the requests of local_extremes against both relays."""

    def __init__(self, args, run, stock, release, apex, only):
        super().__init__(args, run, stock, release, apex)
        self.only = only

    def execute(self):
        self.make_genesis()
        self.prepare_marrow()
        self.plan()
        self.write_manifest()
        self.nodes["relay"].start()
        self.listening("relay", cluster.RELAY_PORT)
        for name, node in self.nodes.items():
            if name != "relay":
                node.start()
        self.observe()
        self.drive()

    def drive(self):
        self.require("both relays follow the producers past 2k blocks", self.wait(
            lambda: all(self.chain(n) and self.chain(n)[-1]["block"] > 2 * self.args.k for n in RELAYS), 120))
        self.freeze()
        cases = local_extremes.all_cases(probes.CONWAY, self.chain("control")[-1])
        if self.only:
            cases = [case for case in cases if re.search(self.only, case[0])]
        magic = self.args.magic
        stock = local_extremes.Node(self.socket("control"), magic, probes.VERSION, forkproof.CONTROL_PORT)
        marrow = local_extremes.Node(self.socket("relay"), magic, probes.VERSION, cluster.RELAY_PORT)
        tally = local_extremes.Tally()
        for case, kind, request in cases:
            tally.judge(case, stock.replies(kind, request), marrow.replies(kind, request))
            if not marrow.alive():
                tally.stopped.append({"case": case})
                break
        self.results["extremes"] = tally.report()
        self.check("no request stops the relay", not tally.stopped, tally.stopped)
        self.check("the relay answers every request as the control", not tally.differ, tally.differ[:4])

    def freeze(self):
        """Hold the producers' announcements until both relays stop at one tip."""
        for _ in range(3):
            self.mute(self.producers)
            if self.settle(list(RELAYS), quiet=2.0, limit=15) and self.tip("control") == self.tip("relay"):
                return
            self.unmute(self.producers)
            self.pause(2)
        self.shape("both relays stop at one tip", False, {n: self.tip(n) for n in RELAYS})


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--marrow", type=Path, required=True, help="marrow binary or release prefix")
    parser.add_argument("--only", help="run only the cases whose names match this regex")
    parser.add_argument("--keep", type=Path, help="keep the report and logs in DIR")
    args = parser.parse_args(argv)
    scenario = forkproof.parse_args(["--marrow", str(args.marrow),
                                     *(["--keep", str(args.keep)] if args.keep else [])])
    if cluster.MOUNT_MARK in os.environ:
        run = Path(os.environ.pop(cluster.MOUNT_MARK))
        return forkproof.inside(scenario, run, functools.partial(Extremes, only=args.only))
    cluster.pinned_inputs()  # fetches the inputs once, while there is still a network
    if subprocess.run([*cluster.UNSHARE, "true"]).returncode:
        cluster.log("cannot make private user, network, mount and pid namespaces")
        return 125
    mount = tempfile.mkdtemp(prefix="marrow-extremes.")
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
    except cluster.Failure as error:
        cluster.log(f"harness: {error}")
        sys.exit(125)
