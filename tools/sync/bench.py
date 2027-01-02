#!/usr/bin/env python3
"""Time a sync from origin to a fixed block against a frozen, private reference peer, for
Marrow, cardano-node and Dingo v0.103.3 (ROADMAP M6, "Genesis sync").

    bench.py --network NAME [--source DIR] [--source-overlay] [--chunks N] [--node NODE]...
             [--runs R] [--tracing quiet|pinned] [--state full|light] [--cores N]
             [--memory GIB] [--timeout S] [--stall S] [--source-timeout S] [--retries N] [--work DIR]
             [--report FILE] [--env NODE:NAME=VALUE]... [--keep] [--stop-slower]
             [--publish LOCAL PEER PORT | --connect LOCAL PEER PORT] [--token-file FILE]

NODE is cardano-node, dingo or marrow=PATH (.build/bin/marrow of a workspace, or bin/marrow
of a release bundle). NAME, --source and --chunks are those of tools/reference/reference.py.
For example, on a build host:

    python3 tools/sync/bench.py --network vector-mainnet --source "$HOME/ogmios-lab/src-db" \\
        --chunks 1 --node cardano-node --node dingo --node marrow=.build/bin/marrow

For a separate source machine, first use --publish without --node on the machine
that has the chain. Once it reports ready, use --connect without --source on the
candidate machine. Swap LOCAL and PEER. Both must be private IPv4 addresses on
the same WireGuard link. Use the same network, chunks and state mode and a fresh
32-byte random token file, readable only by the owner on each machine. The
reference and all candidates still run in isolated network namespaces. Only a
node-to-node stream, frozen verification data and CPU samples cross this link.
Both hosts must use the same sync tools and profile pins. The report records their hashes.

reference.py starts the stock cardano-node pinned in the profile as the source peer of the first N
chunks, in a network namespace with loopback only. Each run starts one node with an empty
data volume and that peer as its only upstream, and times from the node's start:

    n2c     its node-to-client socket answers
    tip     its tip is the source's last block (slot and hash)
    fetch   a node-to-node client finds that block and receives its bytes over BlockFetch
    query   the answers at that point agree with the source before the forced stop
    ready   the last of these: the time that the gate compares

Then SIGKILL, and a restart without an upstream: the node must come back to the same block
(durability against a process stop, not a power loss). On that node the harness compares its
ledger answers with the source's, follows its whole chain over ChainSync from origin and
fetches the blocks at both ends of each chunk; then SIGINT.

With --stop-slower, first complete a sync and all recovery checks for each control. On later
runs, stop a control still making progress below the target after the slowest Marrow ready time
so far (1.5 times that on Vector mainnet), rounded up to whole seconds, at least 60 s. Use only
a lower bound for that run. A bound cannot show that a control finished or recovered. The run took
longer than its bound, so an equal median can still show that Marrow is faster. The final median
comparison can also be unproven. Without the option, run every node to completion.

Every node runs in a cgroup of its own (MemoryMax, no swap) on the same physical cores; the
source and the harness use the others. The cgroup is a user systemd scope or, without a user
bus, one that the harness makes under its own service: start that system service with
-p Delegate=yes -p DelegateSubgroup=harness and no MemoryMax at or below --memory. Without
either, the benchmark refuses to run. --runs orders the nodes in a Williams design. A node
that exits before the end of its run fails it. A failed sync still records the resources that
can be read. The load measurements cover sync, not the separate restart and state comparison.

Separate cores do not stop other work on a host from taking cache, memory bandwidth, clock
speed and disk time. The report counts, for each sync, the CPU time and disk traffic of both
hosts outside the lab's own service. A run with more than the small limits of report.py does
not count for the gate. --retries N measures such a run again at the same place in the order,
up to N times, even on failure. Keep each void try. A failure without these readings counts.
A retry cannot clear a failed recovery or state check. The gate needs quiet hosts and the
delegated service.

The Cardano profiles run Genesis selection, in which a node drops a peer that idles at a tip
older than 36 h before it has all blocks. There the source serves 7 chunks past the end
block (more than the header forecast), so that no candidate idles there first, and every
candidate keeps its mode, with peer sharing off so that it trusts its one peer. Stage the
longer prefix first: reference.py --fetch --network cardano-preprod --chunks 12.

--tracing quiet (default) gives cardano-node and Marrow the pinned node configuration with
the reference lab's tracing and monitoring settings; consensus, ledger and protocol settings
stay. Dingo logs warnings only. --tracing pinned uses the pinned files and each node's own
monitoring (the operator's view; it slows the stock node, so it cannot pass the gate). Dingo
always runs Praos selection (its Genesis mode stalls with one private peer), storage mode
core with APIs off, validateHistorical and strictUtxoValidation on, no tip intersection and
no Mithril.

The lab gate asks that Marrow's median ready time is below that of both controls: on Vector
mainnet at most two thirds of the faster one's (aim: half), elsewhere anything less than it, so a
tie does not pass. It is unproven when anything is missing. Each control must run: if one has no
complete run, Marrow cannot pass. The release gate is never awarded here. --report (default
report.json in the work folder) is rewritten after every run. Exit status: 0 if each planned run
gave a complete measurement or a requested time bound, 1 otherwise, 125 if the reference lab failed
or no candidate can have a memory limit of its own.
"""

import argparse
import itertools
import json
import math
import os
import platform
import shutil
import signal
import socket
import subprocess
import sys
import tarfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REFERENCE = HERE.parent / "reference"
sys.path[:0] = [str(HERE), str(REFERENCE), str(HERE.parent / "state"),
                str(HERE.parent / "clients")]
import labfiles  # noqa: E402
import n2c  # noqa: E402
import nodes  # noqa: E402
import probe  # noqa: E402
import reference  # noqa: E402
import report  # noqa: E402

SOURCE_PORT, NODE_PORT = 24600, 24700
POLL = 0.1  # seconds between checks of a candidate
PROGRESS_SECONDS = 300
SETTLE = 60  # seconds that a restarted node may stand below the tip without progress
QUERY_WINDOW = 30  # seconds after the tip for the node to serve and answer it
# Chunks past the end block in a GenesisMode lab: 151,200 slots, more than the header
# forecast of 3k/f = 129,600 slots, so no candidate reaches the source's tip before the end.
HEADROOM = 7


def say(message):
    print(f"sync: {message}", file=sys.stderr, flush=True)


def node_spec(text):
    kind, _, path = text.partition("=")
    if kind not in nodes.KINDS or (kind == "marrow") != bool(path):
        raise argparse.ArgumentTypeError(f"{text!r}: cardano-node, dingo or marrow=PATH")
    return kind, path


def env_spec(text):
    node, _, rest = text.partition(":")
    name, equals, value = rest.partition("=")
    if node not in nodes.KINDS or not name or not equals:
        raise argparse.ArgumentTypeError(f"{text!r}: NODE:NAME=VALUE")
    return node, name, value


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--network", required=True, choices=sorted(reference.NODE_RELEASES))
    parser.add_argument("--source", type=Path, help="closed ImmutableDB (see reference.py)")
    parser.add_argument("--source-overlay", action="store_true",
                        help="use a private copy-on-write view of the closed source (see reference.py)")
    parser.add_argument("--chunks", type=int, help="chunks of the prefix")
    parser.add_argument("--node", type=node_spec, action="append", default=[])
    role = parser.add_mutually_exclusive_group()
    role.add_argument("--publish", nargs=3, metavar=("LOCAL", "PEER", "PORT"))
    role.add_argument("--connect", nargs=3, metavar=("LOCAL", "PEER", "PORT"))
    parser.add_argument("--token-file", type=Path, help="one private 32-byte token for this run")
    parser.add_argument("--runs", type=int, help="runs of each node (default: at least 3, "
                        "a multiple of the number of nodes)")
    parser.add_argument("--tracing", choices=("quiet", "pinned"), default="quiet")
    parser.add_argument("--state", choices=("full", "light"), default="full",
                        help="light: do not compare the whole UTxO set")
    parser.add_argument("--cores", type=int,
                        help="physical cores of a candidate (default: half)")
    parser.add_argument("--memory", type=int, default=16, help="GiB of a candidate")
    parser.add_argument("--timeout", type=float, default=3600,
                        help="seconds for a sync, and for a recovery")
    parser.add_argument("--stall", type=float, default=300,
                        help="seconds without a new block that fail a sync")
    parser.add_argument("--source-timeout", type=float, default=600)
    parser.add_argument("--retries", type=int, default=0,
                        help="new tries of a run that other work on the hosts disturbed")
    parser.add_argument("--stop-slower", action="store_true",
                        help="stop slower repeats of a verified control and report lower time bounds")
    parser.add_argument("--work", type=Path, help="folder of the data volumes and logs")
    parser.add_argument("--report", type=Path, help="JSON report")
    parser.add_argument("--env", type=env_spec, action="append", default=[])
    parser.add_argument("--keep", action="store_true", help="keep data volumes and logs")
    args = parser.parse_args(argv)
    kinds = [kind for kind, _ in args.node]
    if bool(args.token_file) != bool(args.publish or args.connect):
        parser.error("--token-file is required only with --connect or --publish")
    if args.connect and (args.source or args.source_overlay):
        parser.error("the chain directory belongs on the publisher, not on the candidate")
    if bool(args.publish) == bool(kinds):
        parser.error("--publish runs no candidate; all other runs need at least one --node")
    if args.stop_slower and kinds and ("marrow" not in kinds or len(kinds) < 2):
        parser.error("--stop-slower needs Marrow and a control")
    if args.publish and args.runs is not None:
        parser.error("set --runs on the candidate host only")
    if min(args.source_timeout, args.timeout, args.stall) <= 0:
        parser.error("timeouts must be positive")
    if len(set(kinds)) != len(kinds):
        parser.error("each node once")
    if unused := {node for node, _, _ in args.env} - set(kinds):
        parser.error(f"--env for a node that is not run: {', '.join(sorted(unused))}")
    if args.runs is None:
        args.runs = len(kinds) * -(-report.MIN_RUNS // len(kinds)) if kinds else 1
    if args.runs < 1 or (args.cores is not None and args.cores < 1) or args.memory < 1 or args.retries < 0:
        parser.error("--runs, --cores and --memory must be positive, and --retries not negative")
    if args.chunks is not None and args.chunks < 1:
        parser.error("--chunks must be at least 1")
    if not args.connect and args.source is None and args.network not in reference.CARDANO_NETWORKS:
        parser.error(f"--source is required for {args.network}")
    return args


def split_cpus(cores):
    """(candidate CPUs, the others) by physical core; the same ones if there is no other."""
    groups = {}
    for cpu in sorted(os.sched_getaffinity(0)):
        siblings = Path(f"/sys/devices/system/cpu/cpu{cpu}/topology/thread_siblings_list")
        key = siblings.read_text() if siblings.is_file() else str(cpu)
        groups.setdefault(key, []).append(cpu)
    groups = list(groups.values())
    take = cores or max(1, len(groups) // 2)
    candidate = [cpu for group in groups[:take] for cpu in group]
    return candidate, [cpu for group in groups[take:] for cpu in group] or candidate


def filesystem(path):
    """The type of the file system that holds `path`."""
    best, kind = "", "unknown"
    for line in Path("/proc/self/mounts").read_text().splitlines():
        _, mount, mounted = line.split()[:3]
        if os.path.commonpath([mount, str(path)]) == mount and len(mount) > len(best):
            best, kind = mount, mounted
    return kind


def host():
    cpu = next((line.split(":", 1)[1].strip() for line in
                Path("/proc/cpuinfo").read_text().splitlines()
                if line.startswith("model name")), platform.machine())
    memory = int(nodes.fields("/proc/meminfo")["MemTotal"]) * 1024
    return {**nodes.machine(), "kernel": platform.release(), "cpu": cpu, "cpus": os.cpu_count(),
            "memory_bytes": memory}


def candidate(kind, path, root, manifest, profile, args, chunks):
    """(binary, default environment, pinned configuration files or None) of a node kind."""
    if kind != "marrow":
        tools, files, _ = reference.inputs(root, manifest, kind, profile, args.source, chunks,
                                           profile_release=True, tools_only=True)
        return tools["node"], {}, files
    binary = Path(path).resolve()
    if not os.access(binary, os.X_OK):
        raise reference.Failure(f"{binary} is not an executable")
    env = {"MARROW_CACHE": str(root)}
    if binary.parent.parent.name == ".build":  # a workspace build
        libraries = binary.parents[2] / "pkg/plutus/lib"
        if libraries.is_dir():
            inherited = os.environ.get("LD_LIBRARY_PATH")
            env["LD_LIBRARY_PATH"] = ":".join(filter(None, [str(libraries), inherited]))
    return binary, env, None


def prepare(args):
    """Fetch and check every input, then run the benchmark inside the reference lab."""
    if args.node:  # refuse before any work or ticket: an unlimited run proves nothing
        nodes.isolation(args.memory << 30)
    root = Path(os.environ.get("MARROW_CACHE") or Path.home() / ".cache/marrow/m0").resolve()
    manifest = json.loads(reference.MANIFEST.read_bytes())
    profile = next(p for p in manifest["profiles"] if p["name"] == args.network)
    chunks = args.chunks or reference.DEFAULT_CHUNKS[args.network]
    genesis = profile.get("consensus_mode") == "GenesisMode"
    served = chunks + (HEADROOM if genesis else 0)
    specs, files = {}, None
    for kind, path in args.node:
        binary, env, pinned = candidate(kind, path, root, manifest, profile, args, served)
        files = files or pinned
        env.update({name: value for node, name, value in args.env if node == kind})
        version = subprocess.run(
            [binary, "version" if kind == "dingo" else "--version"], capture_output=True,
            text=True, timeout=60, check=True, env={"PATH": os.defpath, **env})
        specs[kind] = {"binary": str(binary), "sha256": reference.sha256(binary),
                       "version": version.stdout.strip(), "env": env}
        if kind == "marrow":
            libraries = binary.parent.parent / "lib"
            specs[kind]["libraries"] = {
                path.name: reference.sha256(path) for path in sorted(libraries.glob("*")) if path.is_file()
            }
    if files is None:
        _, files, _ = reference.inputs(root, manifest, "cardano-node", profile, args.source,
                                       served, profile_release=True, tools_only=True)
    cpus, others = split_cpus(args.cores)
    work = (args.work or root / "sync" /
            f"{time.strftime('%Y%m%dT%H%M%S')}-{os.getpid()}").resolve()
    work.mkdir(parents=True, exist_ok=True)
    if len(os.fsencode(work / "99-cardano-node/node.socket")) > 107:
        raise reference.Failure(f"{work} is too long for a Unix socket path")
    available = None
    if args.source:
        source = args.source.resolve()
        source = source / "immutable" if (source / "immutable").is_dir() else source
        available = len(list(source.glob("*.chunk")))
    order = report.orders([kind for kind, _ in args.node], args.runs) if specs else []
    plan = {
        "network": args.network, "chunks": chunks, "served_chunks": served,
        "magic": profile["network_magic"], "harness": labfiles.hashes(labfiles.SYNC),
        "stock": f"cardano-node {profile['reference']['node']}",
        "source_timeout": args.source_timeout,
        "available_chunks": available, "genesis_mode": genesis,
        "nodes": specs, "files": [[relative, str(path)] for relative, path in files],
        "config": profile["config"]["path"], "peers": profile["peers"],
        "published_node": profile["reference"]["node"], "port": NODE_PORT,
        "tracing": args.tracing, "state": args.state, "order": order,
        "stop_slower": args.stop_slower,
        "cpus": cpus, "source_cpus": others, "memory": args.memory << 30,
        "timeout": args.timeout, "stall": args.stall, "retries": args.retries, "work": str(work),
        "report": str((args.report or work / "report.json").resolve()), "keep": args.keep,
        "host": host(), "filesystem": filesystem(work),
    }
    plan_file = work / "plan.json"
    plan_file.write_text(json.dumps(plan, indent=1) + "\n")

    def lab(prefix, mode):
        command = [sys.executable, str(REFERENCE / "reference.py"), "--profile-release", "--network", args.network,
                   "--chunks", str(prefix), "--port", str(SOURCE_PORT),
                   "--timeout", str(args.source_timeout)]
        if args.source:
            command += ["--source", str(args.source)]
        if args.source_overlay:
            command.append("--source-overlay")
        return [*command, "--", sys.executable, str(Path(__file__).resolve()), mode,
                str(plan_file)]

    os.sched_setaffinity(0, others)  # the lab and the harness stay off the candidate's cores
    if args.connect:
        import bridge
        local, peer, port = args.connect
        with bridge.client(local, peer, int(port), args.token_file) as path:
            return supervised([*reference.UNSHARE, "--", sys.executable, str(Path(__file__).resolve()),
                               "--consumer", str(plan_file), str(path)])
    if served != chunks:  # get answers at the end block from a peer that ends there
        if status := subprocess.run(lab(chunks, "--collect")).returncode:
            raise reference.Failure(f"no answers at the end block: status {status}")
    if args.publish:
        import bridge
        local, peer, port = args.publish
        with bridge.source(local, peer, int(port), args.token_file) as path:
            return supervised([*lab(served, "--publisher"), str(path)])
    os.execv(sys.executable, lab(served, "--inside"))


def supervised(command):
    """Keep the authenticated socket broker alive only for this namespace."""
    with subprocess.Popen(command) as lab:
        try:
            return lab.wait()
        except (reference.Stop, KeyboardInterrupt):
            lab.terminate()
            try:
                lab.wait(timeout=75)
            except subprocess.TimeoutExpired:
                lab.kill()
            raise


def loopback_bytes():
    for line in Path("/proc/net/dev").read_text().splitlines():
        name, _, counters = line.partition(":")
        if name.strip() == "lo":
            return int(counters.split()[0])
    raise reference.Failure("no loopback interface")


def source_process(socket_path):
    """The PID of the reference node that serves `socket_path`."""
    for entry in Path("/proc").iterdir():
        if entry.name.isdigit():
            try:
                argv = (entry / "cmdline").read_bytes().split(b"\0")
            except OSError:
                continue
            if os.fsencode(socket_path) in argv and b"run" in argv:
                return int(entry.name)
    raise reference.Failure("cannot find the source peer process")


def lab_ready():
    """The reference's ready file, after a check that the network is private."""
    info = json.loads(Path(os.environ["REFERENCE_READY"]).read_text())
    interfaces = {name for _, name in socket.if_nameindex()}
    if info["host"] != "127.0.0.1" or interfaces != {"lo"}:
        raise reference.Failure("run this in the private network of the reference lab")
    return info


def observe(plan, info):
    """The end block of the prefix, its work, and the stock node's ledger answers there."""
    immutable = Path(os.environ["REFERENCE_IMMUTABLE"])
    capture = probe.commitment(immutable, plan["chunks"])
    requests = probe.queries(info["tip"]["era"], plan["state"] == "full")
    answers = probe.ask(info["socket"], info["magic"], probe.N2C_VERSIONS[plan["network"]],
                        requests)
    missing = [f"{name}: {value}" for name, value in answers.items()
               if name in probe.STRICT and isinstance(value, str)]
    if missing:
        raise reference.Failure("the source did not answer " + "; ".join(missing))
    return {"tip": info["tip"], **capture,
            "answers": {name: value.hex() if isinstance(value, bytes) else value
                        for name, value in answers.items() if not isinstance(value, str)},
            "unavailable": {name: value for name, value in answers.items() if isinstance(value, str)}}


def collect(plan_path):
    """Save what the candidates are compared with, from a source that ends at the block."""
    plan = json.loads(Path(plan_path).read_text())
    target = observe(plan, lab_ready())
    (Path(plan["work"]) / "target.json").write_text(json.dumps(target) + "\n")
    return 0


def local_source(plan):
    info = lab_ready()
    if plan["served_chunks"] > plan["chunks"]:
        target = json.loads((Path(plan["work"]) / "target.json").read_text())
        # The peer serves more history than the measured segment.
        for path in Path(os.environ["REFERENCE_IMMUTABLE"]).iterdir():
            with path.open("rb") as stream:
                while stream.read(1 << 20):
                    pass
    else:
        target = observe(plan, info)
    return info, target, source_process(info["socket"])


class Lab:
    """The source peer of this run and what every candidate is compared with."""

    def __init__(self, plan, source=None):
        self.plan, self.remote = plan, source
        if source is None:
            self.info, target, self.source_pid = local_source(plan)
            self.source_cpus, self.source_host = plan["source_cpus"], plan["host"]
            self.source_disk = nodes.source_disk()
        else:
            self.info, target = source.record["info"], source.record["target"]
            self.info["port"] = SOURCE_PORT
            self.source_cpus, self.source_host = source.record["cpus"], source.record["host"]
            plan["available_chunks"] = source.record["available_chunks"]
        self.magic = self.info["magic"]
        self.version = probe.N2C_VERSIONS[plan["network"]]
        self.proof = target["proof"]
        self.headroom = plan["served_chunks"] > plan["chunks"]
        self.end = target["tip"]
        self.tip = (self.end["slot"], bytes.fromhex(self.end["hash"]))
        self.tip_block = bytes.fromhex(target["block"])
        self.work, self.digest = target["work"], target["digest"]
        self.blocks = sum(entry["blocks"] for entry in self.work.values())
        self.requests = probe.queries(self.end["era"], plan["state"] == "full")
        self.answers = {name: value if name == "UTxO" else bytes.fromhex(value)
                        for name, value in target["answers"].items()}
        self.answers.update(target["unavailable"])
        if self.answers.keys() != self.requests.keys():
            raise reference.Failure("the reference and the candidates have different query sets")
        self.unit, self.disk = nodes.isolation(plan["memory"]), nodes.disk_of(plan["work"])
        if self.unit:
            say(f"each candidate runs in a cgroup of its own under {self.unit}")

    def reached(self, point, block):
        """Whether a node's tip is at the end block, or past it behind a longer source."""
        if point is None:
            return False
        if block == self.end["block"]:
            return point == self.tip
        return self.headroom and block > self.end["block"] and point[0] > self.end["slot"]

    def start(self, argv, env, run, sequence, phase):
        name = f"marrow-sync-{os.getpid()}-{sequence}-{phase}"
        return nodes.Process(argv, env, run / "node.log", self.plan["cpus"],
                             self.plan["memory"], name, self.unit)


def until(lab, process, check, what):
    """check() until it returns a value, while the node runs and before the deadline."""
    while True:
        process.check()
        if (value := check()) is not None:
            return value
        if process.elapsed() > lab.plan["timeout"]:
            raise reference.Failure(f"no {what} within {lab.plan['timeout']:.0f} s")
        time.sleep(POLL)


def sync(lab, process, run, record, cutoff):
    """Return True at a readable and fetchable tip, False only for a measured control bound."""
    times = record["times"]
    watcher = probe.Watcher(run / "node.socket", lab.magic, lab.version)
    samples, step = [], 1.0
    last, changed, longest = 0, 0.0, 0.0
    reported, previous = 0.0, 0

    def at_tip():
        nonlocal last, changed, longest, step, reported, previous
        # A reply that arrives late can describe a tip from before the cutoff.
        past = cutoff is not None and process.elapsed() > cutoff
        sample = watcher.sample()
        now = process.elapsed()
        if sample:
            times.setdefault("n2c_s", now)
            point, block = sample
            reached = lab.reached(point, block)
            advanced = block > last
            stop = (past and advanced and bool(samples) and point is not None
                    and block < lab.end["block"] and point[0] < lab.end["slot"]
                    and now <= lab.plan["timeout"] and now - changed <= lab.plan["stall"])
            if advanced:
                longest = max(longest, now - changed)
                last, changed = block, now
            if reached or stop or not samples or now - samples[-1][0] >= step:
                samples.append([now, point[0] if point else None, block])
                if len(samples) > 1000:  # keep the report small on long syncs
                    del samples[1::2]
                    step *= 2
            if reached:
                times["tip_s"] = now
                return True
            if stop:
                process.check()
                return False
            if now - reported >= PROGRESS_SECONDS:
                rate = (block - previous) / (now - reported)
                say(f"{record['node']} after {now:.0f} s: block {block} of {lab.end['block']}, "
                    f"{rate:.1f} blocks/s since the last sample, {now - changed:.1f} s since progress")
                reported, previous = now, block
        if now - changed > lab.plan["stall"]:
            raise reference.Failure(f"stalled at block {last} of {lab.end['block']}")
        return None

    try:
        if not until(lab, process, at_tip, "synced tip"):
            return False
    finally:
        watcher.close()
        record["progress"] = samples
        record["longest_stall_s"] = round(max(longest, process.elapsed() - changed), 3)

    def fetched():
        try:
            probe.fetch_block(lab.plan["port"], lab.magic, lab.tip, lab.tip_block)
        except (OSError, reference.Failure) as error:  # its server may follow its ledger
            if process.elapsed() > times["tip_s"] + QUERY_WINDOW:
                raise reference.Failure(f"the end block is not fetchable: {error}")
            return None
        return process.elapsed()

    times["fetch_s"] = until(lab, process, fetched, "BlockFetch of the tip")
    light = {name: lab.requests[name] for name in probe.READY if name in lab.requests}
    expected = {name: lab.answers[name] for name in light}

    def queried():
        answers = probe.ask(run / "node.socket", lab.magic, lab.version, light,
                            lab.tip if lab.headroom else None)
        silent = {name: value for name, value in answers.items() if isinstance(value, str)}
        if not silent:
            elapsed = process.elapsed()
            ready = record["checks"]["ready_state"] = probe.compare(expected, answers)
            if problems := probe.state_problems(ready, record["node"]):
                raise reference.Failure("incorrect state before SIGKILL: " + "; ".join(problems))
            return elapsed
        if process.elapsed() > times["tip_s"] + QUERY_WINDOW:
            raise reference.Failure(f"no ledger answers at the tip: {silent}")
        return None

    times["query_s"] = until(lab, process, queried, "ledger answers")
    times["ready_s"] = max(times["tip_s"], times["fetch_s"], times["query_s"])
    return True


def recover(lab, process, run):
    """Seconds until the restarted node holds the synced tip again, from its own disk."""
    watcher = probe.Watcher(run / "node.socket", lab.magic, lab.version)
    last, changed = None, None

    def at_tip():
        nonlocal last, changed
        sample = watcher.sample()
        if not sample:
            return None
        point, block = sample
        if lab.reached(point, block):
            return process.elapsed()
        if block != last:
            last, changed = block, process.elapsed()
        elif process.elapsed() - changed > SETTLE:
            raise reference.Failure(f"after SIGKILL and a restart without an upstream the "
                                    f"node holds block {block}, not the synced tip")
        return None

    try:
        return until(lab, process, at_tip, "recovered tip")
    finally:
        watcher.close()


def verify(lab, node, run, record):
    checks = record["checks"]
    answers = probe.ask(run / "node.socket", lab.magic, lab.version, lab.requests,
                        lab.tip if lab.headroom else None)
    checks["state"] = probe.compare(lab.answers, answers)
    if isinstance(answers.get("UTxO"), dict):
        checks["utxo"] = answers["UTxO"]
    checks["differences"] = {
        name: {"source": lab.answers[name], "node": answers[name]} if name == "UTxO" else
              {"source": lab.answers[name][:1024].hex(), "node": answers[name][:1024].hex()}
        for name, result in checks["state"].items() if result == "different"}
    if problems := probe.state_problems(checks["state"], node):
        raise reference.Failure("the state differs from the source: " + "; ".join(problems))
    # Up to the end block: behind a longer source the candidate holds more.
    headers, blocks = probe.check_commitment(lab.plan["port"], lab.magic, lab.proof, lab.blocks)
    checks["serving"] = {"chainsync_headers": headers, "blockfetch_blocks": blocks}


def counters(lab):
    """Running totals of the source, the streams, and all other work on the hosts."""
    others = nodes.other_cpu_seconds(lab.unit)
    disk = nodes.other_disk_bytes(lab.unit, lab.disk)
    if lab.remote:
        source, relay, source_busy, source_others, source_disk, streams = lab.remote.sample()
    else:  # the same host
        source, relay, streams = nodes.cpu_seconds(lab.source_pid), 0, 0
        source_busy, source_others = nodes.busy_seconds(lab.source_cpus), others
        source_disk = disk if lab.source_disk == lab.disk else nodes.other_disk_bytes(lab.unit, lab.source_disk)
    return {"source": source, "relay": relay, "source_busy": source_busy, "streams": streams,
            "source_others": source_others, "others": others, "lo": loopback_bytes(),
            "busy": nodes.busy_seconds(lab.plan["cpus"]),
            "disk": disk, "source_disk": source_disk}


def stop_and_measure(lab, process, run, before):
    """SIGKILL the node; its resources, and what the source, the loopback and other work used
    during the same window."""
    out = process.usage()
    window = process.elapsed()
    process.kill()  # do not leave a candidate running for a remote counter round trip
    spent = {name: total - before[name] for name, total in counters(lab).items()}
    if lab.remote and not spent["streams"]:
        raise reference.Failure("a candidate had no connection to the remote peer")

    def share(seconds, cpus):
        return None if math.isnan(seconds) else max(0.0, seconds) / window / cpus

    if lab.remote:
        out.update(remote_sessions=spent["streams"], source_forward_cpu_s=round(spent["relay"], 3))
    out.update(window_s=window, data_bytes=nodes.tree_bytes(run / "db"),
               log_bytes=(run / "node.log").stat().st_size, lo_bytes=spent["lo"],
               source_cpu_s=round(spent["source"], 3),
               source_cpu_fraction=share(spent["source"] + spent["relay"], len(lab.source_cpus)),
               source_busy_fraction=share(spent["source_busy"], len(lab.source_cpus)),
               foreign_cpu_fraction=share(spent["busy"] - out["cpu_s"], len(lab.plan["cpus"])),
               host_foreign_cpu_fraction=share(spent["others"], lab.plan["host"]["cpus"]),
               source_host_foreign_cpu_fraction=share(spent["source_others"], lab.source_host["cpus"]),
               foreign_disk_mb_s=share(spent["disk"], 1e6),
               source_foreign_disk_mb_s=share(spent["source_disk"], 1e6),
               load_average=os.getloadavg()[0])
    return out


def keep_usage(lab, process, run, before, record):
    """What a failed sync used, as far as it can still be read. The run stays failed, with the
    error of the sync."""
    exited = process.child.poll() is not None
    try:
        resources = stop_and_measure(lab, process, run, before)
    except Exception as error:
        record["resources_error"] = f"{type(error).__name__}: {error}"
        return
    if exited:  # its /proc files are gone, so these would read as zero
        for key in ("rss_peak_bytes", "read_bytes", "written_bytes", "threads", "cpus_allowed"):
            del resources[key]
    record["resources"] = resources


def run_once(lab, node, sequence, cutoff):
    """One sync from an empty volume. Only a control repeat can stop before recovery."""
    plan = lab.plan
    run = Path(plan["work"]) / f"{sequence:02}-{node}"
    run.mkdir()  # fails if the data volume is not new
    record = {"node": node, "ok": False, "times": {}, "resources": {}, "checks": {}}
    processes = []
    try:
        with open(plan["nodes"][node]["binary"], "rb") as binary:  # warm, for every run
            while binary.read(1 << 24):
                pass
        os.sync()  # the writeback of earlier runs does not compete with this one
        nodes.write_config(run, plan)
        argv, env = nodes.configure(run, plan, node, lab.info["port"])
        record["argv"], record["env"] = argv, env
        if node == "dingo":
            record["dingo_yaml"] = (run / "dingo.yaml").read_text()
        before = counters(lab)
        process = lab.start(argv, env, run, sequence, "sync")
        processes.append(process)
        try:
            complete = sync(lab, process, run, record, cutoff)
        except Exception:
            keep_usage(lab, process, run, before, record)
            raise
        record["resources"] = stop_and_measure(lab, process, run, before)
        if not complete:
            if process.child.returncode != -signal.SIGKILL or record["resources"]["oom_kills"]:
                raise reference.Failure("the control failed before the requested stop")
            record["stop"] = {"status": process.child.returncode}
            record["ready_lower_bound_s"] = cutoff
            return record
        say(f"{node} reached a readable and fetchable tip in {record['times']['ready_s']:.2f} s; restarting")
        argv, env = nodes.configure(run, plan, node, None)
        process = lab.start(argv, env, run, sequence, "recovery")
        processes.append(process)
        record["times"]["recovered_s"] = recover(lab, process, run)
        say(f"{node} recovered in {record['times']['recovered_s']:.2f} s; checking state and block samples")
        verify(lab, node, run, record)
        process.check()
        record["stop"] = dict(zip(("status", "seconds"), process.stop()))
        status = record["stop"]["status"]
        if status not in (0, -signal.SIGINT):
            raise reference.Failure(f"the node did not stop on SIGINT: exit status {status}")
        record["ok"] = True
    except Exception as error:  # a candidate's fault fails its run, not the benchmark
        record["failure"] = f"{type(error).__name__}: {error}"
        if processes:
            record["log_tail"] = processes[-1].tail()
    finally:
        for process in processes:
            process.kill()
        if not plan["keep"]:
            shutil.rmtree(run)
    return record


def notes(lab):
    plan = lab.plan
    placement = ("independent source host; one authenticated WireGuard path for all candidates"
                 if lab.remote else "source and candidates share one host and disk; unshaped loopback")
    out = [placement,
           f"source: {lab.info['node']}; the profile publishes node {plan['published_node']}",
           "work counts the frozen inputs, not node-internal operations. A failed transaction "
           "can stop at its first failing redeemer",
           "durability is a SIGKILL and a restart, not a power loss"]
    if plan["stop_slower"]:
        out.append("a stopped control gives only a lower bound, not a ready time or recovery check")
    if plan["available_chunks"] is not None:
        out.append(f"the prefix is {plan['chunks']} of {plan['available_chunks']} source "
                   "chunks; a release gate needs the pinned end block")
    if plan["genesis_mode"]:
        out.append(f"GenesisMode: the source serves {HEADROOM} chunks past the end block, "
                   "and every candidate has peer sharing off to trust its one peer")
    if "dingo" in plan["nodes"]:
        out.append("Dingo: Praos selection, storage mode core, APIs off, historical and "
                   "strict UTxO validation, no tip intersection, no Mithril")
    return out


def save(document, path):
    part = path.with_name(path.name + ".part")
    part.write_text(json.dumps(document, indent=1) + "\n")
    part.replace(path)


def inside(plan, source=None):
    lab = Lab(plan, source)
    document = {
        "schema": report.SCHEMA, "network": plan["network"], "chunks": plan["chunks"],
        "harness": plan["harness"],
        "source": {"node": lab.info["node"], "tip": lab.end, "prefix_sha256": lab.digest,
                   "served_chunks": plan["served_chunks"], "served_tip": lab.info["tip"],
                   "sample_blocks": sum(length for _, _, length, _ in lab.proof["ranges"]),
                   "available_chunks": plan["available_chunks"]},
        "work": lab.work, "host": plan["host"],
        "limits": {"candidate_cpus": plan["cpus"], "source_cpus": lab.source_cpus,
                   "harness_cpus": plan["source_cpus"], "link": "wireguard" if source else "loopback",
                   "memory_bytes": plan["memory"], "filesystem": plan["filesystem"],
                   "stop_slower": plan["stop_slower"],
                   "timeout_s": plan["timeout"], "stall_s": plan["stall"]},
        "tracing": plan["tracing"], "state_check": plan["state"], "nodes": plan["nodes"],
        "order": plan["order"], "runs": [], "void": [], "notes": notes(lab),
    }
    if "UTxO" in lab.answers:
        document["source"]["utxo"] = lab.answers["UTxO"]
    if source:
        document["source"]["host"] = lab.source_host
    planned = sum(map(len, plan["order"]))
    path = Path(plan["report"])
    tries = itertools.count()
    try:
        for turn, order in enumerate(plan["order"]):
            for position, node in enumerate(order):
                sequence = len(document["runs"])
                place = {"sequence": sequence, "round": turn, "position": position}
                cutoff = report.stop_after(document, node, document["runs"])

                def once():
                    say(f"run {sequence + 1}/{planned}: {node}")
                    return {**place, **run_once(lab, node, next(tries), cutoff)}

                def keep(record, why):
                    say(f"run {sequence + 1}/{planned}: {node} {report.timing(record)}, "
                        f"void: {'; '.join(why)}")
                    document["void"].append({**record, "void": why})
                    save(report.evaluate(document, planned), path)

                record = report.settled(once, plan["retries"], keep)
                if report.measured(record):
                    say(f"run {sequence + 1}/{planned}: {node} {report.timing(record)}; "
                        f"other work during sync: {report.other_work([record])}")
                else:
                    say(f"run {sequence + 1}/{planned}: {node} FAILED: "
                        f"{record['failure'][:2000]}")
                document["runs"].append(record)
                save(report.evaluate(document, planned), path)
    finally:
        save(report.evaluate(document, planned), path)
        print(report.render(document), flush=True)
        print(f"report: {path}", flush=True)
    return 0 if document["complete"] else 1


def main(argv):
    try:
        for number in reference.SIGNALS:
            signal.signal(number, reference.interrupt)
        if argv[:1] == ["--collect"]:
            return collect(argv[1])
        if argv[:1] == ["--inside"]:
            return inside(json.loads(Path(argv[1]).read_bytes()))
        if argv[:1] in (["--publisher"], ["--consumer"]):
            import remote
            plan = json.loads(Path(argv[1]).read_bytes())
            if argv[0] == "--publisher":
                return remote.publish(argv[2], plan, *local_source(plan))
            reference.activate_loopback()
            with remote.connect(argv[2], plan, SOURCE_PORT) as source:
                return inside(plan, source)
        return prepare(parse_args(argv))
    except reference.Stop as stop:
        return 128 + stop.signum
    except (reference.Failure, OSError, subprocess.SubprocessError, KeyError,
            ValueError, n2c.Bad, tarfile.TarError) as error:
        say(f"failed: {error}")
        return 125


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
