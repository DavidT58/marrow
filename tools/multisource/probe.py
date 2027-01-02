#!/usr/bin/env python3
"""How a node fetches one history from several peers: the ranges and blocks that it asks for,
the duplicate bodies that it gets, the transfer time, its answers and whether it recovers when
the first peer asked fails.

    tools/reference/reference.py --network vector-testnet --source DIR --chunks 3 \\
        --profile-release -- python3 tools/multisource/probe.py [NAME=]BINARY... [stock]

BINARY is a `marrow` release (`bin/marrow`; a sibling `lib/` goes first in its library path);
`stock` is the pinned cardano-node. Use --mode serve to test Marrow's other launch mode.
For each scenario the systems run one after another against
the same stock peer, each with --peers links of its own as its topology. A link sends on only
what the stock peer sent: it delays each segment by --delay-ms, paces, holds or closes.

    clean        all links alike
    slow         the first link asked for a block sends its bodies at --slow-kib
    close        ... sends half of that range, then closes and stays away
    silent       ... sends no body at all, but keeps ChainSync and KeepAlive going
    tail-silent  the system first syncs all but the last --tail blocks over one link that keeps
    tail-close   back the later headers. Then all headers arrive at once from every link and no
                 other message follows: a body that is not asked for again stays missing.
    tip-silent   tail-silent with the wall clock of the node just after the tip, so that Marrow
                 fetches for the deadline. Not for stock, which is linked statically.
    control      every link keeps the tail back: the run must stall. Not run by default.

Near the tip both nodes must fetch for the deadline, which a historical chain cannot give the
stock node. These scenarios run alone, without tools/reference: a stock producer forges on a
private network (tip.py), with 12 links unless --peers says otherwise.

    python3 tools/multisource/probe.py --scenarios near-tip,near-tip-stall [NAME=]BINARY... stock

    near-tip         the bodies asked for each block, and the time from header to adoption
    near-tip-stall   the first link asked for every --stall-every'th block sends half of it and
                     holds the rest for --stall-seconds

A scenario passes when the system reaches the stock tip, answers as the stock node does and
serves stock blocks, and the fault applied. A stall is --stall seconds without a block that the
system did not have and without a new tip. The limit of a BlockFetch message is 60 s, so a node
that asks another peer at any point after that limit goes on well before the default.

The table and --report give the ranges and blocks asked, the blocks and bytes that the links
sent on, the unique ones, the duplicates, the time from the first request to the tip, the
longest time without a new block and the blocks that the faulty link sent (all of them: the
slow link was the only source). --require-max-duplicate-ratio and --require-max-slowdown judge
the last system, for example the candidate after the baseline.
"""
import argparse
import calendar
import contextlib
import dataclasses
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "tools" / part) for part in ("reference", "state", "cluster")]
sys.path.append(str(ROOT / "tests"))
import links  # noqa: E402
import n2c  # noqa: E402
import reference  # noqa: E402
import relay  # noqa: E402
import tip as neartip  # noqa: E402


@dataclasses.dataclass(frozen=True)
class Scenario:
    fault: str | None = None
    tail: bool = False  # the system has all but the last --tail blocks
    near: bool = False  # its wall clock is just after the tip
    every: bool = False  # each link has the fault, so the run must stall
    live: bool = False  # a producer forges new blocks, see tip.py


SCENARIOS = {
    "clean": Scenario(),
    "slow": Scenario("slow"),
    "close": Scenario("close"),
    "silent": Scenario("silent"),
    "tail-silent": Scenario("silent", tail=True),
    "tail-close": Scenario("close", tail=True),
    "tip-silent": Scenario("silent", tail=True, near=True),
    "control": Scenario("silent", tail=True, every=True),
    "near-tip": Scenario(live=True),
    "near-tip-stall": Scenario("stall", live=True),
}
STALLED = "stalled: "
# The stock node is the control. With a silent peer it waits for that peer before it asks another one
# (10.4.1: 60 s near the tip, 360 s in a sync from the start), so it gets this long and its results of
# the silent scenarios are recorded without a pass rule.
STOCK_SILENT_SECONDS = 1500


class Stalled(Exception):
    pass


class System:
    def __init__(self, spec, mode):
        name, equals, path = spec.partition("=")
        if not equals:
            name, path = "stock" if spec == "stock" else "marrow", spec
        self.name, self.stock = name, path == "stock"
        self.mode = "run" if self.stock else mode
        self.env = dict(os.environ)
        if self.stock:
            cli = os.environ.get("REFERENCE_CLI")  # near the tip, tip.py picks the release
            self.binary = cli and Path(cli).with_name("cardano-node")
            return
        self.binary = Path(path).resolve(strict=True)
        library = self.binary.parent.parent / "lib"
        if (library / "libmarrow_plutus.so").exists():
            self.env["LD_LIBRARY_PATH"] = f"{library}:{self.env.get('LD_LIBRARY_PATH', '')}"


def topology(ports):
    if os.environ["REFERENCE_PROFILE"].startswith("vector-"):
        return {"Producers": [{"addr": "127.0.0.1", "port": port, "valency": 1} for port in ports]}
    group = {"accessPoints": [{"address": "127.0.0.1", "port": port} for port in ports],
             "advertise": False, "trustable": True, "hotValency": len(ports),
             "warmValency": len(ports)}
    return {"localRoots": [group], "publicRoots": [], "bootstrapPeers": None,
            "useLedgerAfterSlot": -1}


@contextlib.contextmanager
def node(system, folder, ports, env):
    """The system under test with peers at `ports`. Its log goes to folder/node.log."""
    (folder / "topology.json").write_text(json.dumps(topology(ports)))
    if system.mode == "serve":
        command = neartip.serve_argv(system.binary, os.environ["REFERENCE_CONFIG"], folder / "topology.json",
                                     folder / "db", folder / "node.socket", relay.RELAY_PORT, len(ports))
    else:
        command = [system.binary, "run", "--config", os.environ["REFERENCE_CONFIG"],
                   "--topology", folder / "topology.json", "--database-path", folder / "db",
                   "--socket-path", folder / "node.socket", "--host-addr", "127.0.0.1",
                   "--port", str(relay.RELAY_PORT)]
    if not system.stock:
        with relay.running(command, folder, "node", signal.SIGTERM, env=env) as process:
            yield process
        return
    read, write = os.pipe()  # the stock node stops cleanly when the pipe closes
    with os.fdopen(read, "rb") as reader, os.fdopen(write, "wb") as writer:
        with relay.running([*command, "--shutdown-ipc", str(read)], folder, "node",
                           ipc=(reader, writer), env=env) as process:
            yield process


def wait_point(process, path, magic, version, wanted, meter, stall, timeout):
    """Poll the chain point of the system until it is `wanted`."""
    started = moved = time.monotonic()
    point = None
    while True:
        relay.check_running(process)
        try:
            with n2c.Client(path, magic, timeout=10, version=version) as client:
                latest = relay.point(client)
        except (OSError, n2c.Bad):
            latest = point  # the socket is not there yet, or the node is busy
        now = time.monotonic()
        if latest != point:
            point, moved = latest, now
        if point == wanted:
            return
        if meter and meter.progress:
            moved = max(moved, meter.progress)
        slot = point[0] if point else "origin"
        if now - moved > stall:
            raise Stalled(f"{STALLED}no new block for {stall:g} s, at slot {slot}")
        if now - started > timeout:
            raise Stalled(f"{STALLED}not at the tip after {timeout:g} s, at slot {slot}")
        time.sleep(0.05)


def prefix_database(args, system, chain, info, version, work):
    """A database of `system` that has all but the last --tail blocks."""
    folder = work / f"prefix-{system.name}"
    folder.mkdir()
    allowed = {header for _, header in chain.points[:-args.tail]}
    link = links.PrefixLink(info["port"], args.delay, allowed)
    try:
        with node(system, folder, [link.port], system.env) as process:
            wait_point(process, folder / "node.socket", info["magic"], version,
                       list(chain.points[-args.tail - 1]), None, args.stall, args.timeout)
    finally:
        link.close()
    return folder / "db"


def lab_clock(info, version, work):
    """The environment in which the wall clock of a node starts ten seconds after the slot of
    the tip (relay.historical_clock at the N2C version of this network). Only a dynamically
    linked node reads it."""
    with n2c.Client(info["socket"], info["magic"], version=version) as stock:
        year, day, picos = n2c.decode(stock.query([1]))
        history = n2c.decode(stock.query([0, [2, [0]]]))
    slot = info["tip"]["slot"]
    start, _, params = next(row for row in reversed(history) if row[0][1] <= slot)
    genesis = calendar.timegm((year, 1, 1, 0, 0, 0)) + (day - 1) * 86400
    at = genesis + (picos + start[0]) // 10**12 + (slot - start[1]) * params[1] // 1000
    library = work / "clock.so"
    subprocess.run([os.getenv("CC") or os.getenv("BLOOD_CC") or "cc", "-O2", "-shared", "-fPIC",
                    "-Wall", "-Wextra", "-Werror", f"-DLAB_UNIX_SECOND={at + 10}",
                    ROOT / "tools/reference/labclock.c", "-o", library, "-ldl"], check=True)
    return {"LD_PRELOAD": str(library)}


def scenario_run(args, name, system, chain, info, version, work, prefix, clock):
    """One scenario with one system; its facts and what is wrong with them."""
    scenario = SCENARIOS[name]
    recorded = system.stock and scenario.fault == "silent"
    limits = (STOCK_SILENT_SECONDS,) * 2 if recorded else (args.stall, args.timeout)
    folder = work / f"{name}-{system.name}"
    folder.mkdir()
    if scenario.tail:
        shutil.copytree(prefix, folder / "db")
    meter = links.Meter(chain)
    fault = (links.Fault(scenario.fault, args.slow_kib * 1024, scenario.every)
             if scenario.fault else None)
    paths = [links.BodyLink(f"link{i}", info["port"], args.delay, meter, fault)
             for i in range(args.peers)]
    env = {**system.env, **clock} if scenario.near else system.env
    facts = {"scenario": name, "system": system.name}
    error = None
    started = time.monotonic()
    try:
        with node(system, folder, [link.port for link in paths], env) as process:
            wait_point(process, folder / "node.socket", info["magic"], version,
                       list(chain.points[-1]), meter, *limits)
            reached = time.monotonic()
            meter.drain()
            facts["sync_seconds"] = round(reached - started, 3)
            if meter.first_request:
                facts["fetch_seconds"] = round(reached - meter.first_request, 3)
            relay.compare_local(folder / "node.socket", info, version)
            relay.check_blocks(info, relay.RELAY_PORT)
    except Stalled as stall:
        meter.unfinished()
        error = str(stall)
    except (AssertionError, RuntimeError, OSError, subprocess.SubprocessError, n2c.Bad,
            reference.Failure) as failure:
        error = f"{type(failure).__name__}: {failure}"
    finally:
        for link in paths:
            link.close()
    facts.update(meter.summary())
    facts["connections"] = {link.name: len(link.opened) for link in paths}
    log = folder / "node.log"
    if log.exists():
        warnings = [line for line in log.read_text(errors="replace").splitlines()
                    if line.partition(" ")[2].startswith(("marrow warn", "marrow error"))]
        facts["warnings"], facts["warning_lines"] = len(warnings), warnings[:5]
        if args.logs:
            shutil.copyfile(log, args.logs / f"{name}-{system.name}.log")
    shutil.rmtree(folder)

    problems = meter.errors[:3]
    if fault:
        facts["fault_link"], facts["fault_held"] = fault.owner and fault.owner.name, fault.held
        if not fault.held:
            problems.append("the fault never applied")
    if scenario.every:
        if not (error or "").startswith(STALLED):
            problems.append(f"no stall without the tail: {error or 'the tip was reached'}")
    elif error:
        problems.append(error)
    # Near the tip a second copy buys latency; around a slow link it buys throughput.
    ratio, limit = facts["duplicate_ratio"], args.require_max_duplicate_ratio
    judged = system.name == args.systems[-1].name and not (scenario.near or scenario.fault == "slow")
    if judged and limit is not None and ratio and ratio > limit:
        problems.append(f"duplicate ratio {ratio} above {limit}")
    if recorded:
        facts["recorded"], problems = problems, []
    facts["problems"] = problems
    return facts


COLUMNS = (("scenario", "<12"), ("system", "<12"), ("result", "<7"), ("fetch s", ">8"),
           ("ranges", ">7"), ("asked", ">8"), ("got", ">8"), ("unique", ">8"), ("got/uniq", ">8"),
           ("dup MiB", ">8"), ("gap s", ">7"), ("faulty", ">8"))


def row(facts):
    if facts.get("skipped"):
        return (facts["scenario"], facts["system"], "skipped") + ("-",) * (len(COLUMNS) - 3)
    ratio = facts["duplicate_ratio"]
    faulty = facts.get("fault_link")
    result = "record" if "recorded" in facts else "FAIL" if facts["problems"] else "pass"
    return (facts["scenario"], facts["system"], result,
            f"{facts['fetch_seconds']:.2f}" if "fetch_seconds" in facts else "-",
            facts["requests"], facts["requested_blocks"], facts["delivered_blocks"],
            facts["unique_blocks"], f"{ratio:.2f}" if ratio else "-",
            f"{facts['duplicate_bytes'] / 2**20:.2f}", f"{facts['longest_gap_seconds']:.2f}",
            facts["links"][faulty].get("blocks", 0) if faulty else "-")


def table(results):
    lines = [" ".join(f"{title:{spec}}" for title, spec in COLUMNS)]
    for facts in results:
        lines.append(" ".join(f"{value!s:{spec}}" for value, (_, spec)
                              in zip(row(facts), COLUMNS)))
    return "\n".join(lines)


def judge_slowdown(results, system, limit):
    """A fault that leaves good links may make `system` at most `limit` times as slow as its
    clean run."""
    runs = {facts["scenario"]: facts for facts in results if facts["system"] == system}
    clean = runs["clean"].get("fetch_seconds")
    for name in ("slow", "close", "silent"):
        if not (facts := runs.get(name)):
            continue
        took = facts.get("fetch_seconds")
        if clean is None or took is None:
            facts["problems"].append(f"no {name} and clean times to compare")
        elif took > limit * clean:
            facts["problems"].append(f"{took} s, above {limit} times the clean run of {clean} s")


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("systems", nargs="+", metavar="[NAME=]BINARY|stock")
    parser.add_argument("--mode", choices=("run", "serve"), default="run", help="Marrow launch mode")
    parser.add_argument("--scenarios", default=",".join(n for n, s in SCENARIOS.items()
                                                        if n != "control" and not s.live))
    parser.add_argument("--peers", type=int, help="links (default 3, near the tip 12)")
    parser.add_argument("--blocks", type=int, default=60, help="near the tip: measured blocks")
    parser.add_argument("--max-concurrency-deadline", type=int, default=2,
                        help="near the tip: in the node configuration, as Prime and Vector set it")
    parser.add_argument("--stall-every", type=int, default=4)
    parser.add_argument("--stall-seconds", type=float, default=10)
    parser.add_argument("--stock-release", default="10.1.4", help="near the tip: the stock node")
    parser.add_argument("--require-max-lag-ms", type=float, metavar="M",
                        help="near the tip: fail the last system when its p95 delay, or its "
                             "longest delay of a stalled block, is over M ms above stock")
    parser.add_argument("--tail", type=int, default=32)
    parser.add_argument("--delay-ms", type=float, default=5)
    parser.add_argument("--slow-kib", type=float, default=256, help="KiB/s of the slow link")
    parser.add_argument("--stall", type=float, default=150, help="seconds without progress")
    parser.add_argument("--timeout", type=float, default=900, help="seconds of one run")
    parser.add_argument("--require-max-duplicate-ratio", type=float, metavar="R",
                        help="fail a run of the last system above R blocks got per unique block; "
                             "not slow and tip-silent, where a second copy is wanted")
    parser.add_argument("--require-max-slowdown", type=float, metavar="F",
                        help="fail a slow, close or silent run of the last system that takes "
                             "over F times its clean run")
    parser.add_argument("--report", type=Path, help="write the facts of each run as JSON")
    parser.add_argument("--logs", type=Path, help="keep the log of each node there")
    args = parser.parse_args(argv)
    args.scenarios = args.scenarios.split(",")
    if unknown := [name for name in args.scenarios if name not in SCENARIOS]:
        parser.error(f"unknown scenarios {unknown}; choose from {', '.join(SCENARIOS)}")
    live = {SCENARIOS[name].live for name in args.scenarios}
    if len(live) > 1:
        parser.error("the near-tip scenarios run alone: they need no tools/reference")
    if True in live and args.blocks < 1:
        parser.error("--blocks must be positive")
    if "near-tip-stall" in args.scenarios:
        if args.stall_every < 1 or not 0 < args.stall_seconds < float("inf"):
            parser.error("--stall-every and --stall-seconds must be positive and finite")
        if neartip.WARMUP % args.stall_every + args.blocks < args.stall_every:
            parser.error("no measured block would stall; increase --blocks or reduce --stall-every")
    if args.peers is None:
        args.peers = 12 if True in live else 3
    if args.peers < 2 or args.tail < 1:
        parser.error("--peers must be at least 2 and --tail at least 1")
    if args.require_max_slowdown is not None and "clean" not in args.scenarios:
        parser.error("--require-max-slowdown needs the clean scenario")
    args.delay = args.delay_ms / 1000
    args.systems = [System(spec, args.mode) for spec in args.systems]
    if len({system.name for system in args.systems}) != len(args.systems):
        parser.error("each system needs its own name: NAME=BINARY")
    return args


def near_tip(args, argv):
    """The scenarios with a producer, in private namespaces of their own."""
    if (status := neartip.namespaced(argv, args.stock_release)) is not None:
        return status
    if args.logs:
        args.logs.mkdir(parents=True, exist_ok=True)
    results = []
    with tempfile.TemporaryDirectory(prefix="tip-") as directory:
        for scenario in args.scenarios:
            for system in args.systems:
                print(f"== {scenario}: {system.name}", flush=True)
                facts = neartip.run(args, scenario, SCENARIOS[scenario].fault == "stall", system,
                                    Path(directory))
                results.append(facts)
                print(neartip.table([facts]), *facts["problems"], sep="\n", flush=True)
    neartip.judge(args, results)
    print(neartip.table(results), flush=True)
    for facts in results:
        for problem in facts["problems"]:
            print(f"FAIL {facts['scenario']} {facts['system']}: {problem}", flush=True)
    if args.report:
        args.report.write_text(json.dumps(results, indent=1) + "\n")
    return 1 if any(facts["problems"] for facts in results) else 0


def main(argv):
    args = parse_args(argv)
    if SCENARIOS[args.scenarios[0]].live:
        return near_tip(args, argv)
    info = json.loads(Path(os.environ["REFERENCE_READY"]).read_text())
    if info["host"] != "127.0.0.1" or {name for _, name in socket.if_nameindex()} != {"lo"}:
        raise SystemExit("run the probe under tools/reference/reference.py, in its private network")
    chain = links.Chain(Path(os.environ["REFERENCE_IMMUTABLE"]), info["chunks"])
    tip = info["tip"]
    if (chain.points[-1][0], chain.points[-1][1].hex()) != (tip["slot"], tip["hash"]):
        raise SystemExit("the ImmutableDB copy does not end at the tip of the stock peer")
    if args.tail >= len(chain.points):
        raise SystemExit(f"--tail must be less than the {len(chain.points)} blocks of the prefix")
    name = info["profile"]
    version = 23 if name.startswith("cardano-") else 18 if name.startswith("prime-") else 20
    if args.logs:
        args.logs.mkdir(parents=True, exist_ok=True)
    print(f"{name}: {len(chain.points)} blocks, {chain.size / 2**20:.1f} MiB, from {info['node']}; "
          f"{args.peers} links", flush=True)
    results = []
    with tempfile.TemporaryDirectory(prefix="marrow-multi-") as directory:
        work = Path(directory)
        near = any(SCENARIOS[s].near for s in args.scenarios)
        clock = lab_clock(info, version, work) if near else {}
        prefixes = {}
        for scenario in args.scenarios:
            for system in args.systems:
                if SCENARIOS[scenario].near and system.stock:
                    results.append({"scenario": scenario, "system": system.name,
                                    "skipped": "stock is linked statically", "problems": []})
                    continue
                if SCENARIOS[scenario].tail and system.name not in prefixes:
                    print(f"== {system.name}: sync all but the last {args.tail} blocks", flush=True)
                    prefixes[system.name] = prefix_database(args, system, chain, info, version, work)
                print(f"== {scenario}: {system.name}", flush=True)
                facts = scenario_run(args, scenario, system, chain, info, version, work,
                                     prefixes.get(system.name), clock)
                results.append(facts)
                print(table([facts]), *facts["problems"],
                      *(f"recorded, no pass rule: {p}" for p in facts.get("recorded", [])), sep="\n", flush=True)
    if args.require_max_slowdown is not None:
        judge_slowdown(results, args.systems[-1].name, args.require_max_slowdown)
    print(table(results), flush=True)
    for facts in results:
        for problem in facts["problems"]:
            print(f"FAIL {facts['scenario']} {facts['system']}: {problem}", flush=True)
    if args.report:
        settings = {key: value for key, value in vars(args).items()
                    if key not in ("systems", "report", "logs")}
        systems = [{"name": s.name, "binary": str(s.binary)} for s in args.systems]
        report = {"reference": info, "blocks": len(chain.points), "bytes": chain.size,
                  "systems": systems, "settings": settings, "runs": results}
        args.report.write_text(json.dumps(report, indent=1, default=str) + "\n")
    return 1 if any(facts["problems"] for facts in results) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
