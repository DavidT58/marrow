#!/usr/bin/env python3
"""Serve one frozen Vector chain point from Marrow and Dingo v0.103.3 side by side, and run API
reads against both on the private loopback of the reference lab.

    paired.py --network NAME --source DIR --marrow PATH [--marrow-db DIR --dingo-db DIR]
              [--chunks N] [--manifest FILE]... [--probe] [--cores N] [--memory GIB]
              [--source-timeout S] [--timeout S] [--settle-timeout S] [--client-timeout S]
              [--work WORK] [--keep] [-- CLIENT [ARG]...]

NAME is vector-mainnet or vector-testnet; --source and --chunks are those of
tools/reference/reference.py. PATH is .build/bin/marrow of a workspace or bin/marrow of a release
bundle. For example, on a build host (sample.py needs one `contracts.py fetch` before):

    python3 tools/apilab/paired.py --network vector-mainnet --source "$HOME/ogmios-lab/src-db" \\
        --chunks 5 --marrow .build/bin/marrow --manifest ogmios.json --manifest blockfrost.json \\
        -- python3 tools/apilab/sample.py --values values.json --out {out} \\
        --ogmios-port {ogmios_port} --blockfrost-port {blockfrost_port}

reference.py serves the first N chunks from the stock cardano-node in a network namespace with
loopback only; each manifest must be at the last block of that prefix. Then:

1. `marrow serve` and `dingo serve`, both in storage mode api, sync from that node into a data
   folder of their own (or serve copies of closed databases, see below), each in a cgroup with
   the same memory limit, both on the same CPUs; the node, this harness and the clients run on
   the other CPUs. Marrow serves Ogmios on 127.0.0.1:1337 and Blockfrost on 3030, Dingo on 1338
   and 3031.
2. Each is ready when its Ogmios (both tips and the height) and its Blockfrost
   (/blocks/latest) answer the stock tip exactly and its indexer gauges show that same
   point without lag. Record progress each minute to distinguish recovery, sync and
   indexing. The two sync at once: their ready_s is not a sync measurement.
3. CLIENT, if given, runs once for each server (marrow, then dingo) to capture its answers. In
   its arguments {server}, {ogmios_url}, {blockfrost_url}, {ogmios_port}, {blockfrost_port},
   {pid}, {slot}, {hash}, {height} and {out} (a new folder) stand for the values of that run.
   PAIRED_SERVER to PAIRED_OUT hold the same values; MARROW_OGMIOS_URL, MARROW_BLOCKFROST_URL,
   DINGO_OGMIOS_URL and DINGO_BLOCKFROST_URL name both servers. It also inherits the
   REFERENCE_* variables of reference.py (stock node socket, CLI and ImmutableDB copy), for
   expected values that come from neither server.
4. For each --manifest, both servers must first be idle (no syncing or indexing left); then
   `workload.py run` compares the two (--probe: answers, no load). A step of the load counts
   only if work outside the lab stays within the quiet limits (workload.py). Only a delegated
   system service can show that (a user service has no I/O accounting): start paired.py with
   -p Delegate=yes -p DelegateSubgroup=harness, as for tools/sync/bench.py. Otherwise the
   answers still count, but no workload passes.
5. Both must still hold the point. Then they stop and their data folders go (--keep).

With --marrow-db and --dingo-db (both or neither) there is no sync. Each DIR is the --data-dir
of a closed database of that server at the point; a Dingo one may lack its API index, which the
first serve builds. Each is copied to WORK/NAME/db before either server starts, and the servers
get no peer. The harness only reads DIR: it refuses symbolic links, hard links and special files
in it, a change during the copy, and a WORK inside it or inside --source. A tip past the point,
or another block at its slot, fails the run at once, a tip that stays below it for 60 s too. At
the point, each API has until --timeout to catch up. paired.json records each copy (database)
and the seconds until the server served the point as open_s, not ready_s. With --keep,
WORK/NAME/db, indexed, can be the DIR of a later run.

WORK (new; default $MARROW_CACHE/paired/TIME-PID) gets paired.json, the workload reports, the
captures and the server logs. Exit status: 0 both served the point, each CLIENT run succeeded
and each workload passed; 1 a server, its database copy, a CLIENT run or a workload failed; 2 a
workload is unproven or refused; 125 the harness or the reference lab failed.
"""
import argparse
import contextlib
import json
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import time

sys.dont_write_bytecode = True  # leave the shared worktree unchanged
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "sync"), str(HERE.parent / "reference")]
import bench  # noqa: E402  its imports need tools/state and tools/clients, which it adds
import labfiles  # noqa: E402
import nodes  # noqa: E402
import reference  # noqa: E402
import workload  # noqa: E402

SERVERS = ("marrow", "dingo")
APIS = ("ogmios", "blockfrost")
SOURCE_PORT = 24600  # the stock node; all ports are private to its loopback
PORTS = {"marrow": {"node": 24701, "ogmios": 1337, "blockfrost": 3030, "metrics": 12797},
         "dingo": {"node": 24702, "ogmios": 1338, "blockfrost": 3031, "metrics": 12798}}
MEASURES = {
    "marrow": {"marrow_" + key for key in (
        "recovery_height", "recovery_target", "validated_slot", "blockfrost_slot",
        "blockfrost_current", "blockfrost_gap_slots", "blockfrost_history_stops_total",
        "blockfrost_catchup_seconds_total", "api_seconds_total", "api_max_turn_seconds",
        "api_queued_bytes", "ogmios_readers", "blockfrost_readers",
        "ogmios_requests_total", "blockfrost_requests_total")},
    "dingo": {"dingo_indexer_tip_slot", "dingo_indexer_lag_blocks"},
}
POLL = 0.5
IDLE_WINDOW = 5.0  # seconds
IDLE_CPU = 0.5  # CPU seconds of a server in that window: it no longer syncs or indexes
STALL = 60.0  # seconds: a chain without a peer that stays below the point will not reach it
# Dingo as the sync benchmark runs it, but in api storage mode with the two APIs under test and
# the metrics listener, which holds the indexer's gauges.
DINGO_API = (nodes.DINGO_STRICT.replace("storageMode: core", "storageMode: api")
             + nodes.DINGO_QUIET + """\
bindAddr: "127.0.0.1"
healthPort: 0
metricsPort: %(metrics)d
tokenRegistry: {enabled: false}
plugins:
  api:
    ogmios: {provider: builtin, config: {port: %(ogmios)d}}
    blockfrost: {provider: builtin, config: {host: "127.0.0.1", port: %(blockfrost)d}}
    kupo: {provider: builtin, config: {port: 0}}
    mesh: {provider: builtin, config: {port: 0}}
    utxorpc: {provider: builtin, config: {port: 0}}
""")


def say(message):
    print(f"paired: {message}", file=sys.stderr, flush=True)


def url(name, api):
    return f"http://127.0.0.1:{PORTS[name][api]}" + ("/api/v0" if api == "blockfrost" else "")


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--network", required=True, choices=reference.DINGO_NETWORKS)
    parser.add_argument("--source", required=True, type=Path,
                        help="closed ImmutableDB (see reference.py)")
    parser.add_argument("--chunks", type=int, help="chunks of the prefix (default: reference.py)")
    parser.add_argument("--marrow", required=True, type=Path, help="the marrow binary")
    parser.add_argument("--marrow-db", type=Path,
                        help="with --dingo-db: serve copies of these closed data folders, no sync")
    parser.add_argument("--dingo-db", type=Path, help="the closed data folder of Dingo")
    parser.add_argument("--manifest", type=Path, action="append", default=[],
                        help="a frozen workload.py manifest at the end of the prefix; repeatable")
    parser.add_argument("--probe", action="store_true",
                        help="workload.py --probe: check the answers, offer no load")
    parser.add_argument("--cores", type=int,
                        help="physical cores of the servers (default: half)")
    parser.add_argument("--memory", type=int, default=16, help="GiB of each server")
    parser.add_argument("--source-timeout", type=float, default=600,
                        help="seconds for the stock node to serve the prefix")
    parser.add_argument("--timeout", type=float, default=3600,
                        help="seconds for both servers to serve the point, indexes included")
    parser.add_argument("--settle-timeout", type=float, default=600,
                        help="seconds for both servers to become idle")
    parser.add_argument("--client-timeout", type=float, default=14400,
                        help="seconds for one CLIENT or workload run")
    parser.add_argument("--work", type=Path, help="new folder of the results and data folders")
    parser.add_argument("--keep", action="store_true", help="keep the data folders")
    parser.add_argument("command", nargs=argparse.REMAINDER,
                        help="-- CLIENT [ARG]...: the capture command")
    args = parser.parse_args(argv)
    if args.command[:1] == ["--"]:
        args.command = args.command[1:]
    if args.command and not shutil.which(args.command[0]):
        parser.error(f"no program {args.command[0]}")
    if args.probe and not args.manifest:
        parser.error("--probe needs a --manifest")
    if (args.marrow_db is None) != (args.dingo_db is None):
        parser.error("give --marrow-db and --dingo-db together")
    if args.chunks is None:
        args.chunks = reference.DEFAULT_CHUNKS[args.network]
    if args.chunks < 1 or args.memory < 1 or (args.cores is not None and args.cores < 1):
        parser.error("--chunks, --memory and --cores must be positive")
    if min(args.source_timeout, args.timeout, args.settle_timeout, args.client_timeout) <= 0:
        parser.error("timeouts must be positive")
    return args


def database_files(source, below=Path()):
    """{path below `source`: (size, mtime_ns), None for a folder} of a closed database, each
    folder before its content. Refuses links and special files: a copy must be complete and share
    no file with another place."""
    files = {}
    with os.scandir(source / below) as entries:
        for entry in entries:
            path, info = below / entry.name, entry.stat(follow_symlinks=False)
            if stat.S_ISDIR(info.st_mode):
                files[path] = None
                files.update(database_files(source, path))
            elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
                files[path] = info.st_size, info.st_mtime_ns
            else:
                raise reference.Failure(f"{source / path} is a link or a special file")
    return files


def database_sources(args):
    """{server: data folder} of the closed databases to copy; {} to sync from the stock node."""
    if args.marrow_db is None:
        return {}
    sources = {"marrow": args.marrow_db.resolve(), "dingo": args.dingo_db.resolve()}
    marrow, dingo = sources.values()
    if marrow.is_relative_to(dingo) or dingo.is_relative_to(marrow):
        raise reference.Failure("each server needs a database of its own")
    for name, source in sources.items():
        if not source.is_dir() or not any(database_files(source).values()):
            raise reference.Failure(f"--{name}-db {source} is not a folder with a database")
    return sources


def copy_database(source, target):
    """Copy the closed database at `source`, which is only read, into the new folder `target`;
    returns the record of the copy for paired.json."""
    started = time.monotonic()
    files = database_files(source)
    target.mkdir()
    for path, found in files.items():
        if found is None:
            (target / path).mkdir()
        else:
            shutil.copyfile(source / path, target / path)
    if database_files(source) != files:
        raise reference.Failure(f"{source} changed during the copy: it is not closed")
    sizes = [found[0] for found in files.values() if found]
    return {"copied_from": str(source), "files": len(sizes), "bytes": sum(sizes),
            "copy_s": round(time.monotonic() - started, 1)}


def prepare(args):
    """Check every input, then run inside the reference lab that serves the prefix."""
    unit = nodes.isolation(args.memory << 30)  # refuse before any work: a server needs its limit
    measured = unit is not None and (unit / "io.stat").is_file()  # CPU and disk accounting
    if args.manifest and not args.probe and not measured:
        say("not a delegated system service: work outside the lab is not measured, "
            "so no workload can pass")
    databases = database_sources(args)
    source = args.source.resolve()
    immutable = source / "immutable" if (source / "immutable").is_dir() else source
    slot, header_hash = reference.expected_tip(immutable, args.chunks)
    for path in args.manifest:
        manifest = json.loads(path.read_bytes())
        workload.validate(manifest, frozen=True)
        point = manifest["point"]
        if (manifest.get("network", args.network) != args.network
                or (point["slot"], point["id"]) != (slot, header_hash.hex())):
            raise reference.Failure(
                f"{path} is for {manifest.get('network', args.network)} slot {point['slot']} "
                f"{point['id']}; the prefix of {args.chunks} chunks of {args.network} ends at "
                f"slot {slot} {header_hash.hex()}")
    root = Path(os.environ.get("MARROW_CACHE") or Path.home() / ".cache/marrow/m0").resolve()
    pins = json.loads(reference.MANIFEST.read_bytes())
    profile = next(p for p in pins["profiles"] if p["name"] == args.network)
    servers, files = {}, None
    for name in SERVERS:
        binary, env, pinned = bench.candidate(name, args.marrow, root, pins, profile, args,
                                              args.chunks)
        files = files or pinned
        version = subprocess.run(
            [binary, "version" if name == "dingo" else "--version"], capture_output=True,
            text=True, timeout=60, check=True, env={"PATH": os.defpath, **env})
        servers[name] = {"binary": str(binary), "sha256": reference.sha256(binary),
                         "version": version.stdout.strip(), "env": env, "ports": PORTS[name]}
    cpus, others = bench.split_cpus(args.cores)
    if set(cpus) & set(others):
        raise reference.Failure("the clients need CPUs of their own: use fewer --cores")
    work = (args.work or root / "paired" /
            f"{time.strftime('%Y%m%dT%H%M%S')}-{os.getpid()}").resolve()
    if databases and any(work.is_relative_to(path) for path in (source, *databases.values())):
        raise reference.Failure(f"{work} is inside a source that must stay unchanged")
    work.mkdir(parents=True, mode=0o700)  # new: no data folder of an earlier run
    if len(os.fsencode(work / "marrow/node.socket")) > 107:
        raise reference.Failure(f"{work} is too long for a Unix socket path")
    plan = {
        "network": args.network, "chunks": args.chunks, "servers": servers,
        "files": [[relative, str(path)] for relative, path in files],
        "config": profile["config"]["path"], "peers": profile["peers"], "tracing": "quiet",
        "genesis_mode": profile.get("consensus_mode") == "GenesisMode",
        "cpus": cpus, "client_cpus": others, "memory": args.memory << 30,
        "timeout": args.timeout, "settle_timeout": args.settle_timeout,
        "client_timeout": args.client_timeout, "command": args.command,
        "manifests": [str(path.resolve()) for path in args.manifest], "probe": args.probe,
        "work": str(work), "keep": args.keep,
        "databases": {name: str(path) for name, path in databases.items()},
    }
    plan_file = work / "plan.json"
    plan_file.write_text(json.dumps(plan, indent=1) + "\n")
    os.sched_setaffinity(0, others)  # the node, this harness and the clients: not the servers
    os.execv(sys.executable, [
        sys.executable, str(HERE.parent / "reference/reference.py"), "--profile-release",
        "--network", args.network, "--source", str(source), "--chunks", str(args.chunks),
        "--port", str(SOURCE_PORT), "--timeout", str(args.source_timeout), "--",
        sys.executable, str(Path(__file__).resolve()), "--inside", str(plan_file)])


def server_command(plan, name, run):
    """(argv, environment) of a server with a data folder of its own that syncs from the stock
    node."""
    spec, ports = plan["servers"][name], PORTS[name]
    argv = [spec["binary"], "serve", "--network", plan["network"],
            "--cardano-config", run / "config" / plan["config"],
            "--topology", run / "topology.json", "--data-dir", run / "db",
            "--socket-path", run / "node.socket", "--bind-addr", "127.0.0.1",
            "--port", ports["node"], "--peer-sharing=false", "--storage-mode", "api"]
    if name == "dingo":
        (run / "dingo.yaml").write_text(DINGO_API % ports)
        argv += ["--config", run / "dingo.yaml"]
    else:
        argv += ["--ogmios-host", "127.0.0.1", "--ogmios-port", ports["ogmios"],
                 "--blockfrost-host", "127.0.0.1", "--blockfrost-port", ports["blockfrost"],
                 "--metrics-port", ports["metrics"], "--health-port", 0]
    return [str(part) for part in argv], {"PATH": os.defpath, "HOME": str(run), **spec["env"]}


def start(plan, name, unit):
    """The server's process in its own cgroup, and what it was started with. Its data folder
    WORK/NAME exists, with db/ if it was copied there."""
    work = Path(plan["work"])
    run = work / name
    nodes.write_config(run, plan)
    peers = "p2p" if name == "dingo" else plan["peers"]  # Dingo reads P2P topologies
    upstream = None if plan["databases"] else SOURCE_PORT  # a copied database syncs nothing
    (run / "topology.json").write_text(json.dumps(nodes.topology(peers, upstream)) + "\n")
    argv, env = server_command(plan, name, run)
    record = {"argv": argv, "env": env}
    if name == "dingo":
        record["dingo_yaml"] = (run / "dingo.yaml").read_text()
    process = nodes.Process(argv, env, work / f"{name}.log", plan["cpus"], plan["memory"],
                            f"marrow-paired-{os.getpid()}-{name}", unit)
    return process, record


def measures(name):
    """Only fixed metric names, never arbitrary labels, addresses or request bodies."""
    try:
        status, data = workload.Http(PORTS[name]["metrics"], "", 5, False).exchange(
            ("GET", "/metrics", None))
        if status != 200:
            return {"error": f"HTTP {status}"}
        found = {}
        for line in data.decode().splitlines():
            if not line or line.startswith("#"):
                continue
            key = line.split(None, 1)[0].partition("{")[0]
            if key in MEASURES[name]:
                found[key] = float(line.rsplit(None, 1)[1])
        return found
    except workload.FAILURES as error:
        return {"error": str(error)[:200]}


def not_ready(name, tip):
    """Why server `name` does not serve the stock tip from both APIs, or None if it does."""
    ports = PORTS[name]
    point = {"slot": tip["slot"], "id": tip["hash"], "height": tip["block"]}
    for api in APIS:
        session = workload.Http(ports[api], "/api/v0" if api == "blockfrost" else "", 30, True)
        if found := workload.at_point({"api": api, "point": point}, session):  # as the driver
            return f"{api}: {found[1]}"
    gauges = measures(name)
    if name == "dingo":  # Dingo may serve a reply while its index is up to 100 blocks behind
        current = (gauges.get("dingo_indexer_tip_slot") == tip["slot"]
                   and gauges.get("dingo_indexer_lag_blocks") == 0)
    else:
        current = (gauges.get("marrow_blockfrost_slot") == tip["slot"]
                   and gauges.get("marrow_blockfrost_current") == 1)
    if not current:
        return f"indexer gauges {gauges}"
    return None


def off_point(name, tip, below):
    """Why the copied database of server `name` cannot reach the stock tip, or None while it may.
    Without a peer its chain does not grow: a tip past the point, or another block at its slot, is
    wrong at once, and tips below it that stay for STALL seconds are wrong too. `below` keeps
    them."""
    session = workload.Http(PORTS[name]["ogmios"], "", 30, True)
    tips = []
    try:
        for method in ("queryNetwork/tip", "queryLedgerState/tip"):
            request = json.dumps({"jsonrpc": "2.0", "method": method, "id": method}).encode()
            found = json.loads(session.exchange(("POST", "/", request))[1])["result"]
            tips.append((-1, "origin") if found == "origin" else (found["slot"], found["id"]))
    except (*workload.FAILURES, KeyError, TypeError):
        return None  # no tip yet
    finally:
        session.close()
    point = tip["slot"], tip["hash"]
    for slot, header_hash in tips:
        if slot >= point[0] and (slot, header_hash) != point:
            return f"is at slot {slot} {header_hash}, not slot {point[0]} {point[1]}"
    if tips == [point, point]:  # its APIs may still catch up
        below.pop(name, None)
    elif below.get(name, (None,))[0] != tips:
        below[name] = tips, time.monotonic()
    elif time.monotonic() - below[name][1] >= STALL:
        slot, header_hash = tips[1]  # the ledger tip
        return f"stays at slot {slot} {header_hash}, below slot {point[0]}"
    return None


def wait_ready(plan, processes, tip, progress):
    """Seconds from each server's start until both its APIs serve the stock tip. A copied
    database that cannot reach it fails early."""
    started = reported = time.monotonic()
    ready, reasons, below = {}, {}, {}
    while True:
        for name, process in processes.items():
            if name in ready:
                continue
            process.check()
            if reason := not_ready(name, tip):
                reasons[name] = reason
                if plan["databases"] and (wrong := off_point(name, tip, below)):
                    raise reference.Failure(f"the copied database of {name} {wrong}")
            else:
                reasons.pop(name, None)
                ready[name] = process.elapsed()
                say(f"{name} serves the stock tip after {ready[name]:.1f} s")
        if len(ready) == len(processes):
            return ready
        now = time.monotonic()
        if now - reported >= 60 or now - started > plan["timeout"]:
            reported = now
            readings = {name: measures(name) for name in reasons}
            progress.append({"elapsed_s": round(now - started, 2), "waiting": readings})
            say(f"waiting: {reasons}; progress: {readings}")
            if readings.get("marrow", {}).get("marrow_blockfrost_history_stops_total", 0):
                raise reference.Failure("the Marrow history stopped; see the server log")
        if now - started > plan["timeout"]:
            raise reference.Failure(f"no stock tip after {plan['timeout']:.0f} s: {reasons}")
        time.sleep(POLL)


def wait_idle(plan, processes):
    """CPU seconds of each server over the first window in which both are idle."""
    deadline = time.monotonic() + plan["settle_timeout"]
    while True:
        before = {name: nodes.cpu_seconds(p.child.pid) for name, p in processes.items()}
        time.sleep(IDLE_WINDOW)
        for process in processes.values():
            process.check()
        used = {name: round(nodes.cpu_seconds(p.child.pid) - before[name], 2)
                for name, p in processes.items()}
        if max(used.values()) <= IDLE_CPU:
            return used
        if time.monotonic() > deadline:
            raise reference.Failure(f"not idle after {plan['settle_timeout']:.0f} s; CPU seconds "
                                    f"in {IDLE_WINDOW:.0f} s: {used}")


def run_client(plan, argv, env=None):
    """Exit status (None after a timeout) and duration of one client of the servers. What it
    leaves running is killed."""
    started = time.monotonic()
    with subprocess.Popen(argv, env=env, stdin=subprocess.DEVNULL, start_new_session=True) as child:
        try:
            status = child.wait(timeout=plan["client_timeout"])
        except subprocess.TimeoutExpired:
            status = None
        finally:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(child.pid, signal.SIGKILL)
    return {"status": status, "seconds": round(time.monotonic() - started, 1)}


def capture(plan, name, pid, tip):
    """One run of CLIENT against server `name`."""
    folder = Path(plan["work"]) / "captures" / name
    folder.mkdir(parents=True)
    values = {"server": name, **{f"{api}_url": url(name, api) for api in APIS},
              **{f"{api}_port": PORTS[name][api] for api in APIS}, "pid": pid,
              "slot": tip["slot"], "hash": tip["hash"], "height": tip["block"], "out": folder}
    argv = plan["command"]
    for key, value in values.items():
        argv = [part.replace("{%s}" % key, str(value)) for part in argv]
    env = dict(os.environ)
    env.update({f"PAIRED_{key.upper()}": str(value) for key, value in values.items()})
    env.update({f"{other.upper()}_{api.upper()}_URL": url(other, api)
                for other in SERVERS for api in APIS})
    return {"server": name, "argv": argv, **run_client(plan, argv, env)}


def benchmark(plan, index, path, processes):
    """`workload.py run` of one frozen manifest against both servers."""
    api = json.loads(Path(path).read_bytes())["api"]
    result = Path(plan["work"]) / f"report-{index}-{api}.json"
    argv = [sys.executable, str(HERE / "workload.py"), "run", path, str(result)]
    for name in SERVERS:
        argv += [f"--{name}", url(name, api), f"--{name}-pid", str(processes[name].child.pid),
                 f"--{name}-data", str(Path(plan["work"]) / name / "db")]
    if plan["probe"]:
        argv.append("--probe")
    run = run_client(plan, argv)
    verdict = json.loads(result.read_bytes())["grade"]["verdict"] if result.is_file() else None
    return {"manifest": path, "report": str(result), "verdict": verdict, **run}


def exit_status(document):
    captures = [entry["status"] for entry in document["captures"]]
    workloads = [entry["status"] for entry in document["workloads"]]
    if ("failure" in document or any(status != 0 for status in captures)
            or any(status not in (0, 2) for status in workloads)):
        return 1
    return 2 if 2 in workloads else 0


def inside(plan):
    info = bench.lab_ready()  # the stock node at the end of the prefix, on loopback only
    tip = info["tip"]
    for path in plan["manifests"]:
        point = json.loads(Path(path).read_bytes())["point"]
        if point.get("height", tip["block"]) != tip["block"]:
            raise reference.Failure(f"{path}: height {point['height']} is not the stock block "
                                    f"{tip['block']}")
    work = Path(plan["work"])
    document = {
        "schema": "marrow-api-paired/1", "network": plan["network"], "chunks": plan["chunks"],
        "reference": {"node": info["node"], "tip": tip}, "host": bench.host(),
        "cpus": {"servers": plan["cpus"], "clients": plan["client_cpus"]},
        "memory_bytes": plan["memory"],
        "harness": labfiles.hashes((*labfiles.SYNC, "tools/apilab/paired.py",
                                    "tools/apilab/workload.py")),
        "servers": {name: dict(plan["servers"][name]) for name in SERVERS},
        "captures": [], "workloads": [], "progress": [],
    }
    unit = nodes.isolation(plan["memory"])
    processes = {}
    cleanup = contextlib.ExitStack()
    try:
        for name in SERVERS:
            (work / name).mkdir()  # a new data folder
            if not plan["keep"]:  # pushed first, so run after the servers are killed
                cleanup.callback(shutil.rmtree, work / name, ignore_errors=True)
        for name, source in plan["databases"].items():  # both before either server starts
            say(f"copy {source} for {name}")
            document["servers"][name]["database"] = copy_database(Path(source), work / name / "db")
        for name in SERVERS:
            processes[name], started = start(plan, name, unit)
            cleanup.callback(processes[name].kill)
            document["servers"][name].update(started)
        key = "open_s" if plan["databases"] else "ready_s"  # opening a copy is not a sync
        for name, seconds in wait_ready(plan, processes, tip, document["progress"]).items():
            document["servers"][name][key] = seconds
            document["servers"][name]["at_start"] = measures(name)
        if plan["command"]:
            for name in SERVERS:
                document["captures"].append(capture(plan, name, processes[name].child.pid, tip))
        for index, path in enumerate(plan["manifests"], 1):
            idle = wait_idle(plan, processes)  # indexing that the clients started is over too
            document["workloads"].append(
                {**benchmark(plan, index, path, processes), "idle_cpu_s": idle})
        for name, process in processes.items():
            process.check()
            if reason := not_ready(name, tip):
                raise reference.Failure(f"{name} left the point: {reason}")
            document["servers"][name]["usage"] = process.usage()
            document["servers"][name]["at_end"] = measures(name)
        for name, process in processes.items():
            document["servers"][name]["stop"] = dict(zip(("status", "seconds"), process.stop()))
    except Exception as error:  # a server's fault fails the run; the report keeps the evidence
        document["failure"] = f"{type(error).__name__}: {error}"
        say(f"failed: {document['failure']}")
        for name, process in processes.items():
            document["servers"][name]["log_tail"] = process.tail()
    except reference.Stop as stop:
        document["failure"] = f"stopped by signal {stop.signum}"
        raise
    finally:
        for number in reference.SIGNALS:
            signal.signal(number, signal.SIG_IGN)
        try:
            cleanup.close()
        finally:
            document["exit_status"] = exit_status(document)
            bench.save(document, work / "paired.json")
    for entry in document["captures"]:
        say(f"capture of {entry['server']}: exit {entry['status']}")
    for entry in document["workloads"]:
        say(f"{entry['report']}: {entry['verdict']} (exit {entry['status']})")
    say(f"results in {work}")
    return document["exit_status"]


def main(argv):
    for number in reference.SIGNALS:
        signal.signal(number, reference.interrupt)
    try:
        if argv[:1] == ["--inside"]:
            return inside(json.loads(Path(argv[1]).read_bytes()))
        return prepare(parse_args(argv))
    except reference.Stop as stop:
        return 128 + stop.signum
    except (reference.Failure, workload.Refused, OSError, subprocess.SubprocessError, KeyError,
            ValueError, tarfile.TarError) as error:
        say(f"failed: {error}")
        return 125


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
