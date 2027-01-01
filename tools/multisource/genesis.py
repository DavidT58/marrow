#!/usr/bin/env python3
"""A sync in Genesis mode from several stock nodes over links with round trips, one of them slow.

    tools/multisource/genesis.py --source DIR --states DIR --chunks N --peer RTT_MS[:RATE]...
        [--timeout S] [--work DIR] [--report FILE] [NAME=]BINARY... [stock]

An empty node in Genesis mode syncs the first N chunks of Cardano preprod (--source, an
ImmutableDB folder) from one stock cardano-node for each --peer. Each source runs in a network
namespace of its own, behind a veth link with half of RTT_MS in each direction (netem), and sends
at most RATE (a tc rate, as 5mbit). The node learns the sources from a big ledger peer snapshot.
Each source serves 7 chunks past the end block, so that none idles at its old tip before the node
has that block. --states holds stock ledger states as $MARROW_CACHE/reference/states/NETWORK:
db-analyser validates the chunks after the newest one that fits, and the sources start from it.

The systems run one after another: BINARY is a `marrow` release (a sibling `lib/` goes first in
its library path), `stock` the cardano-node of the network. For each, the report gives the time to
the end block, the blocks per second of each tenth of the range, a timeline (each 10 s: block,
slot, processor seconds and MB from each source), the processor time and peak memory, each line
of its log about a closed or failed connection, and the connections that each source saw: a
system passes when it reaches the end block and no source saw a second one.

Run it on a quiet host. It needs an unprivileged user namespace, veth and netem.
"""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "tools" / part) for part in ("reference", "state")]
import n2c  # noqa: E402
import reference  # noqa: E402

NETWORK = "cardano-preprod"
PORT = 3001
AHEAD = 7  # chunks that the sources serve past the end block
NETNS_MARK = "MARROW_GENESIS_LINKS"
# A line of a node's log that tells of a connection that ended or failed.
CLOSED = re.compile(r"closing|closed|disconnect|refused|failure|error|exception|ToCold|EmptyBucket|Density",
                    re.IGNORECASE)
# What the stock node traces of its connections beside its notices.
STOCK_TRACES = (("Net.PeerSelection.Actions", "Info"), ("Net.ConnectionManager.Remote", "Info"),
                ("Consensus.GDD", "Info"), ("ChainSync.Client", "Warning"), ("BlockFetch.Client", "Warning"))


def log(message):
    print(f"genesis {time.strftime('%T')}: {message}", file=sys.stderr, flush=True)


def sh(*argv, netns=None):
    if netns:
        argv = ("nsenter", f"--net={netns}", "--", *argv)
    result = subprocess.run(argv, capture_output=True, text=True, timeout=60)
    if result.returncode:
        raise reference.Failure(f"{' '.join(map(str, argv))}: {result.stderr.strip()[-500:]}")


def new_netns():
    """The path of a new network namespace, which lives as long as this process."""
    held = []

    def make():
        os.unshare(os.CLONE_NEWNET)  # this thread only
        held.append(os.open("/proc/thread-self/ns/net", os.O_RDONLY))

    thread = threading.Thread(target=make)
    thread.start()
    thread.join()
    if not held:
        raise reference.Failure("cannot make a network namespace")
    return f"/proc/{os.getpid()}/fd/{held[0]}"


def run_node(argv, folder, env=None, netns=None):
    # The node gets none of the capabilities that the links need.
    wrap = ["nsenter", f"--net={netns}", "--"] if netns else []
    with open(folder / "node.log", "wb") as out:
        return subprocess.Popen(
            [*wrap, "setpriv", "--ambient-caps=-all", "--inh-caps=-all", "--pdeathsig", "KILL", "--", *argv],
            cwd=folder, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT, env=env)


def stop_node(process):
    if process.poll() is None:
        process.send_signal(signal.SIGINT)
        try:
            process.wait(timeout=60)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def tip(socket, magic):
    """(slot, block number) of the node's tip, or None while it does not answer."""
    try:
        with n2c.Client(socket, magic, timeout=30, version=23) as client:
            point = n2c.decode(client.query([3]))
            number = n2c.decode(client.query([2]))
    except (FileNotFoundError, ConnectionRefusedError, n2c.Bad, TimeoutError, OSError):
        return None
    return (point[0] if point else 0), (number[-1] if number else 0)


class Source:
    """A stock node that serves the chain behind its own link."""

    def __init__(self, number, spec, run):
        rtt, _, self.rate = spec.partition(":")
        self.rtt = float(rtt)
        self.number = number
        self.ip, self.gateway, self.veth = f"11.0.{number}.2", f"11.0.{number}.1", f"s{number}"
        self.folder = run / f"source{number}"
        self.process = None
        self.seen = set()  # inodes of the connections of the node under test

    def link(self):
        netns = new_netns()
        delay = f"{self.rtt / 2:g}ms"
        sh("ip", "link", "add", self.veth, "type", "veth", "peer", "name", "eth0", "netns", netns)
        sh("ip", "addr", "add", self.gateway, "peer", f"{self.ip}/32", "dev", self.veth)
        sh("ip", "link", "set", self.veth, "up")
        sh("tc", "qdisc", "add", "dev", self.veth, "root", "netem", "delay", delay, "limit", "100000")
        sh("ip", "link", "set", "lo", "up", netns=netns)
        sh("ip", "addr", "add", self.ip, "peer", f"{self.gateway}/32", "dev", "eth0", netns=netns)
        sh("ip", "link", "set", "eth0", "up", netns=netns)
        sh("ip", "route", "add", "default", "via", self.gateway, "dev", "eth0", netns=netns)
        slow = ["rate", self.rate, "limit", "1000"] if self.rate else ["limit", "100000"]
        sh("tc", "qdisc", "add", "dev", "eth0", "root", "netem", "delay", delay, *slow, netns=netns)
        self.netns = netns

    def start(self, tools, config, topology, template, chunks, magic):
        database = self.folder / "db"
        (database / "immutable").mkdir(parents=True)
        # Each node opens its own files; only the last chunk could be written again.
        for file in (template / "immutable").iterdir():
            copy = int(file.name[:5]) >= chunks - 1
            (shutil.copyfile if copy else os.link)(file, database / "immutable" / file.name)
        shutil.copytree(template / "ledger", database / "ledger")
        (database / "protocolMagicId").write_text(str(magic))
        (database / "clean").touch()
        self.process = run_node(
            [tools["node"], "run", "--config", config, "--topology", topology, "--database-path", database,
             "--socket-path", self.folder / "node.socket", "--host-addr", self.ip, "--port", str(PORT)],
            self.folder, netns=self.netns)

    def connections(self):
        """The inodes of the established connections to this node."""
        local = f"{int.from_bytes(bytes(map(int, self.ip.split('.'))), 'little'):08X}:{PORT:04X}"
        found = set()
        try:
            table = Path(f"/proc/{self.process.pid}/net/tcp").read_text().splitlines()[1:]
        except FileNotFoundError:
            return found
        for line in table:
            fields = line.split()
            if fields[1] == local and fields[3] == "01":
                found.add(fields[9])
        return found

    def summary(self):
        return {"rtt_ms": self.rtt, "rate": self.rate or None, "connections": len(self.seen)}


def node_config(path, consensus, severity, traces=()):
    """The lab configuration of the network with this consensus mode, default severity and
    further (namespace, severity) traces."""
    config = json.loads(reference.lab_config(path.read_text()))
    configuration = config["Configuration"]
    configuration.setdefault("Consensus", {})["ConsensusMode"] = consensus
    options = configuration["HermodTracing"]["TraceOptions"]
    options[""] = {**options[""], "severity": severity}
    options.update({namespace: {"severity": level} for namespace, level in traces})
    return json.dumps(config, indent=1) + "\n"


def peer_snapshot(sources, magic, slot, header_hash):
    share = 0.9 / len(sources)
    pools = [{"accumulatedStake": (i + 1) * share, "relativeStake": share,
              "relays": [{"address": source.ip, "port": PORT}]}
             for i, source in enumerate(sources)]
    return {"NodeToClientVersion": 23, "NetworkMagic": magic,
            "Point": {"blockPointSlot": slot, "blockPointHash": header_hash.hex()},
            "bigLedgerPools": pools}


def usage(process):
    """Processor seconds and peak resident KiB of a running node."""
    try:
        stat = Path(f"/proc/{process.pid}/stat").read_text().rpartition(")")[2].split()
        status = Path(f"/proc/{process.pid}/status").read_text().splitlines()
    except FileNotFoundError:
        return None, None
    peak = next((int(line.split()[1]) for line in status if line.startswith("VmHWM:")), None)
    return round((int(stat[11]) + int(stat[12])) / os.sysconf("SC_CLK_TCK"), 1), peak


def received(sources):
    """MB that the node under test got from each source: the bytes of its end of each link."""
    table = Path("/proc/net/dev").read_text().splitlines()[2:]
    got = {line.split(":")[0].strip(): int(line.split(":")[1].split()[0]) for line in table}
    return [round(got.get(source.veth, 0) / 1e6, 2) for source in sources]


def sync(name, binary, tools, run, config, topology, sources, magic, end_slot, args):
    folder = run / f"system-{name}"
    folder.mkdir()
    env = None
    if name == "stock":
        binary = tools["node"]
    else:
        binary = binary.resolve()
        env = {**os.environ, "LD_LIBRARY_PATH": str(binary.parent.parent / "lib")}
    socket = folder / "node.socket"
    for source in sources:
        source.seen = set()
    samples = []  # (seconds, slot, block number, processor seconds, MB from each source)
    reached, failure, cpu, peak = None, None, None, None
    started = progress = time.monotonic()
    process = run_node([binary, "run", "--config", config, "--topology", topology,
                        "--database-path", folder / "db", "--socket-path", socket,
                        "--host-addr", "0.0.0.0", "--port", str(PORT)], folder, env)
    try:
        while reached is None and failure is None:
            time.sleep(1)
            now = time.monotonic()
            if process.poll() is not None:
                failure = f"it stopped with status {process.returncode}"
                break
            for source in sources:
                source.seen |= source.connections()
                if source.process.poll() is not None:
                    raise reference.Failure(f"source {source.number} stopped")
            if (found := tip(socket, magic)) is not None:
                if not samples or found[1] > samples[-1][2]:
                    progress = now
                samples.append((round(now - started, 2), *found, usage(process)[0], received(sources)))
                if len(samples) % 30 == 0:
                    log(f"{name}: {now - started:.0f} s, block {found[1]}, slot {found[0]}")
                if found[0] >= end_slot:
                    reached = samples[-1]
                    continue
            if now - started > args.timeout:
                failure = f"no end block after {args.timeout:g} s"
            elif now - progress > 600:
                failure = "no new block for 600 s"
        cpu, peak = usage(process)
        size = (folder / "node.log").stat().st_size if reached else -1
    finally:
        stop_node(process)
        shutil.rmtree(folder / "db", ignore_errors=True)
    with open(folder / "node.log", "rb") as file:
        text = file.read(size).decode(errors="replace")
    closed = [line[:300] for line in text.splitlines() if CLOSED.search(line)]
    result = {
        "system": name, "binary": str(binary), "reached_end": reached is not None, "failure": failure,
        "seconds": reached[0] if reached else None, "blocks": reached[2] if reached else None,
        "blocks_per_second": round(reached[2] / reached[0], 1) if reached else None,
        "cpu_seconds": cpu, "peak_rss_mib": peak // 1024 if peak else None,
        "tenths": tenths(samples), "timeline": [*samples[:-1:10], *samples[-1:]],
        "sources": [source.summary() for source in sources],
        "closed_lines": closed[:200], "closed_line_count": len(closed),
    }
    result["pass"] = reached is not None and all(len(source.seen) <= 1 for source in sources)
    return result


def tenths(samples):
    """Blocks per second of each tenth of the blocks of the run."""
    if not samples or samples[-1][2] == 0:
        return []
    total, out, previous = samples[-1][2], [], (0.0, 0, 0)
    for i in range(1, 11):
        target = total * i // 10
        sample = next(s for s in samples if s[2] >= target)
        seconds = sample[0] - previous[0]
        out.append(round((sample[2] - previous[2]) / seconds, 1) if seconds else None)
        previous = sample
    return out


def lab(args, profile, tools, files, source):
    sh("ip", "link", "set", "lo", "up")
    serve = args.chunks + AHEAD
    immutable = reference.check_source(source, serve, profile, files)
    end_slot = reference.expected_tip(immutable, args.chunks)[0]
    top_slot, top_hash = reference.expected_tip(immutable, serve)
    magic = profile["network_magic"]
    args.work.mkdir(parents=True, exist_ok=True)
    run = Path(tempfile.mkdtemp(prefix="run.", dir=args.work))
    sources = [Source(i + 1, spec, run) for i, spec in enumerate(args.peer)]
    try:
        for relative, path in files:
            target = run / "config" / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, target)
        pinned = run / "config" / profile["config"]["path"]
        source_config = pinned.with_name("source.json")
        source_config.write_text(node_config(pinned, "PraosMode", "Notice"))
        stock_config = pinned.with_name("stock.json")
        stock_config.write_text(node_config(pinned, "GenesisMode", "Notice", STOCK_TRACES))
        marrow_config = pinned.with_name("marrow.json")
        marrow_config.write_text(node_config(pinned, "GenesisMode", "Info"))
        template = run / "template" / "db"
        reference.copy_chunks(immutable, template / "immutable", serve)
        (template / "protocolMagicId").write_text(str(magic))
        log(f"ledger state at slot {top_slot} of {serve} chunks")
        reference.validated_ledger(args.states, profile, tools, source_config, template, serve, top_slot)
        empty = run / "empty.json"
        empty.write_text(json.dumps(reference.EMPTY_TOPOLOGY) + "\n")
        for source_node in sources:
            source_node.link()
            source_node.folder.mkdir()
            source_node.start(tools, source_config, empty, template, serve, magic)
        deadline = time.monotonic() + args.timeout
        for source_node in sources:
            while (found := tip(source_node.folder / "node.socket", magic)) is None or found[0] != top_slot:
                if source_node.process.poll() is not None or time.monotonic() > deadline:
                    raise reference.Failure(f"source {source_node.number} did not serve slot {top_slot}")
                time.sleep(0.5)
        snapshot = run / "peers.json"
        snapshot.write_text(json.dumps(peer_snapshot(sources, magic, top_slot, top_hash)) + "\n")
        topology = run / "topology.json"
        topology.write_text(json.dumps({"localRoots": [], "publicRoots": [], "bootstrapPeers": None,
                                        "useLedgerAfterSlot": 0, "peerSnapshotFile": str(snapshot)}) + "\n")
        links = ", ".join(f"{s.rtt:g} ms{' at ' + s.rate if s.rate else ''}" for s in sources)
        log(f"sources ready: {links}; end slot {end_slot} of {args.chunks} chunks")
        results = []
        for system in args.system:
            name, _, binary = system.rpartition("=")
            name = name or ("stock" if system == "stock" else "marrow")
            config = stock_config if name == "stock" else marrow_config
            result = sync(name, Path(binary), tools, run, config, topology, sources, magic, end_slot, args)
            results.append(result)
            log(json.dumps({k: v for k, v in result.items() if k not in ("closed_lines", "timeline")}))
            for line in result["closed_lines"]:
                log(f"{name}: {line}")
        report = {"network": NETWORK, "chunks": args.chunks, "end_slot": end_slot, "links": links,
                  "cpus": sorted(os.sched_getaffinity(0)), "results": results}
        args.report.write_text(json.dumps(report, indent=1) + "\n")
        log(f"report: {args.report}")
        return 0 if all(result["pass"] for result in results) else 1
    finally:
        for source_node in sources:
            if source_node.process:
                stop_node(source_node.process)
        if args.keep:
            log(f"kept {run}")
        else:
            shutil.rmtree(run)


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("system", nargs="+", metavar="[NAME=]BINARY|stock")
    parser.add_argument("--source", type=Path, required=True, help="preprod ImmutableDB folder")
    parser.add_argument("--states", type=Path, required=True,
                        help="a folder whose reference/states/NETWORK holds stock ledger states")
    parser.add_argument("--chunks", type=int, required=True, help="the chunks that a system syncs")
    parser.add_argument("--peer", action="append", required=True, metavar="RTT_MS[:RATE]")
    parser.add_argument("--timeout", type=float, default=3600, help="seconds for each system")
    parser.add_argument("--work", type=Path, help="a folder for the databases of the run")
    parser.add_argument("--report", type=Path, default=Path("genesis-links.json"))
    parser.add_argument("--keep", action="store_true", help="keep the run folder with the logs")
    args = parser.parse_args(argv)
    cache = Path(os.environ.get("MARROW_CACHE") or Path.home() / ".cache/marrow/m0").resolve()
    args.work = (args.work or cache / "experiments/genesis-links").resolve()
    args.states, args.report = args.states.resolve(), args.report.resolve()
    manifest = json.loads(reference.MANIFEST.read_bytes())
    profile = next(entry for entry in manifest["profiles"] if entry["name"] == NETWORK)
    tools, files, source = reference.inputs(cache, manifest, "cardano-node", profile, args.source.resolve(),
                                            args.chunks + AHEAD)
    if os.environ.get(NETNS_MARK) != "1":
        if subprocess.run([*reference.UNSHARE, "true"]).returncode:
            raise reference.Failure("cannot make a private user and network namespace")
        os.execvpe("unshare", [*reference.UNSHARE, "--", sys.executable, os.path.abspath(__file__), *argv],
                   dict(os.environ, **{NETNS_MARK: "1"}))
    del os.environ[NETNS_MARK]
    return lab(args, profile, tools, files, source)


if __name__ == "__main__":
    for signum in reference.SIGNALS:
        signal.signal(signum, reference.interrupt)
    try:
        sys.exit(main(sys.argv[1:]))
    except reference.Stop as stop:
        sys.exit(128 + stop.signum)
    except reference.Failure as error:
        log(f"failed: {error}")
        sys.exit(125)
