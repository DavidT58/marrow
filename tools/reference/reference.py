#!/usr/bin/env python3
"""Run a command against a private, loopback-only cardano-node 10.5.3 reference peer.

    reference.py --network NAME --source DIR [--chunks N] [--port P] [--keep] -- COMMAND [ARG]...
    reference.py --fetch

The node serves the first N chunks of the closed ImmutableDB at --source (a database
directory or its immutable/ folder; only read). COMMAND runs in the private network
namespace of the node: loopback only, no route to another host. It starts after the node
serves the last block of that prefix over node-to-client and node-to-node, with:

    REFERENCE_HOST REFERENCE_PORT      node-to-node listener (TCP on 127.0.0.1)
    REFERENCE_SOCKET REFERENCE_CLI     node-to-client socket and the matching cardano-cli
    REFERENCE_IMMUTABLE                the disposable ImmutableDB copy that the node serves
    REFERENCE_CONFIG                   the node configuration (genesis files next to it)
    REFERENCE_PROFILE REFERENCE_MAGIC  network name and magic
    REFERENCE_TIP_SLOT REFERENCE_TIP_HASH REFERENCE_TIP_BLOCK
    REFERENCE_READY                    JSON file with these facts and the start time

The node is stopped cleanly when COMMAND ends, also after a signal. Pinned inputs are
fetched once into $MARROW_CACHE/reference (default ~/.cache/marrow/m0/reference). The
first run with a prefix replays it from genesis; later runs load the node's own ledger
snapshot. Exit status: that of COMMAND, or 125 if the reference failed.
"""

import argparse
import ctypes
import fcntl
import hashlib
import json
import os
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
from pathlib import Path

NODE_URL = ("https://github.com/IntersectMBO/cardano-node/releases/download/"
            "10.5.3/cardano-node-10.5.3-linux.tar.gz")
NODE_SHA256 = "03ae05a4bf43d99eed4d003242a1af91c103cfa33e37941dde8ee27fd54a78e9"

# The pinned profile sources of DESIGN.md. Their topology files are not used: they name
# public relays.
NETWORKS = {
    "vector-mainnet": {
        "magic": 764824073,
        "chunks": 5,  # Byron up to slot 86,399, then the first Shelley chunk
        "commit": "52c68ac14efe806080c8c64134264fcd2d039adb",
        "base": "https://raw.githubusercontent.com/Apex-Fusion/vector-mainnet-docker/"
                "{commit}/mainnet/node-10.5.3/config/node/",
        "files": {
            "configuration.yaml":
                "df6098e2678b3e3bc2bfd8e833e0be95d0ce753677053730b7d511afc7bc77fd",
            "genesis/byron/genesis.json":
                "da5d6b3a3de22b4fc8ce7f7441807fc9236e7bb1db6ee685ef70ad1b9bbb8396",
            "genesis/shelley/genesis.json":
                "7fc0ac1560e042887acf2bb53f35e94d5f22f83fa28dffeb9756d138dcb7462c",
            "genesis/shelley/genesis.alonzo.json":
                "768565bf554eb5f0999e9a4d6a26eaedf0b6ed6213a92f79c3a6d9f2a2598109",
            "genesis/shelley/genesis.conway.json":
                "3e0eb9b24b6f36ac2896894abed1e5c7af6db81cf38e4f0b306d6ba167c4fc4a",
        },
    },
    "vector-testnet": {
        "magic": 764824073,
        "chunks": 3,  # Byron up to slot 43,199, then the first Shelley chunk
        "commit": "de7a1061fa7a914cd39577228327a0a81d5abd17",
        "base": "https://raw.githubusercontent.com/Apex-Fusion/vector-docker/"
                "{commit}/public-testnet/node-10.4.1/config/node/",
        "files": {
            "configuration.yaml":
                "feec61815ee757c85cd7086ef0b997a10315417ce7fee297c41e136bf5a06fef",
            "genesis/byron/genesis.json":
                "91e3d8e72898b9b9b4563ba4a23dbe13cc23d5620639358a630ea6f66ad80031",
            "genesis/shelley/genesis.json":
                "733b93ff3d96961fe01eacfafe21f1661e8f1398d039df666e85e9c591033aa1",
            "genesis/shelley/genesis.alonzo.json":
                "768565bf554eb5f0999e9a4d6a26eaedf0b6ed6213a92f79c3a6d9f2a2598109",
            "genesis/shelley/genesis.conway.json":
                "abc8adefc57a5b0fced842f9699a8d24197a9068fce0c2dce8ffcbb56b1db112",
        },
    },
}

# Top-level keys of the pinned configurations that the lab replaces: monitoring listeners
# and verbose tracing. Consensus, ledger and protocol settings stay as published.
REPLACED_KEYS = {"hasEKG", "hasPrometheus", "TraceOptions", "TurnOnLogMetrics",
                 "minSeverity"}
LAB_KEYS = """\
TurnOnLogMetrics: False
minSeverity: Notice
TraceOptions:
  "":
    backends: ["Stdout HumanFormatUncoloured"]
    severity: Notice
"""

NETNS_MARK = "MARROW_REFERENCE_NETNS"
UNSHARE = ["unshare", "--user", "--map-current-user", "--keep-caps", "--net"]
SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)


class Failure(Exception):
    pass


class Stop(BaseException):
    def __init__(self, signum):
        self.signum = signum


def interrupt(signum, _frame):
    raise Stop(signum)


def log(message):
    try:
        print(f"reference: {message}", file=sys.stderr, flush=True)
    except OSError:  # nobody reads stderr after a cancelled remote run; still clean up
        pass


def sha256(path):
    with open(path, "rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def fetch(url, digest, path):
    if path.is_file() and sha256(path) == digest:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    part = path.with_name(path.name + ".part")
    log(f"fetch {url}")
    with urllib.request.urlopen(url, timeout=60) as response, open(part, "wb") as out:
        shutil.copyfileobj(response, out, 1 << 20)
    if sha256(part) != digest:
        raise Failure(f"wrong digest for {url}")
    part.replace(path)


def node_binaries(cache):
    """The node and CLI of the pinned release archive."""
    target = cache / f"cardano-node-10.5.3-{NODE_SHA256[:8]}"
    if not target.is_dir():
        archive = cache / "downloads" / NODE_URL.rsplit("/", 1)[1]
        fetch(NODE_URL, NODE_SHA256, archive)
        stage = Path(tempfile.mkdtemp(prefix="unpack.", dir=cache))
        wanted = {"./bin/cardano-node", "./bin/cardano-cli"}
        with tarfile.open(archive, "r:gz") as tar:
            for member in tar:
                if member.name in wanted:
                    wanted.remove(member.name)
                    out = stage / Path(member.name).name
                    with tar.extractfile(member) as source, open(out, "wb") as file:
                        shutil.copyfileobj(source, file, 1 << 20)
                    out.chmod(0o755)
                    if not wanted:
                        break
        if wanted:
            raise Failure(f"the archive lacks {sorted(wanted)}")
        stage.rename(target)
    return target / "cardano-node", target / "cardano-cli"


def network_files(cache, name):
    network = NETWORKS[name]
    target = cache / "config" / f"{name}-{network['commit'][:8]}"
    base = network["base"].format(commit=network["commit"])
    for relative, digest in network["files"].items():
        fetch(base + relative, digest, target / relative)
    return target


def inputs(cache, names):
    """Fetch and verify the pinned inputs. This needs the network."""
    cache.mkdir(parents=True, exist_ok=True)
    with open(cache / "lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        binaries = node_binaries(cache)
        configs = {name: network_files(cache, name) for name in names}
    return binaries, configs


def index_entries(immutable, chunk):
    """(block offset, header hash, slot or EBB epoch) of each block of a chunk."""
    data = (immutable / f"{chunk:05}.secondary").read_bytes()
    if len(data) % 56:
        raise Failure(f"chunk {chunk}: the secondary index has a partial entry")
    return [(int.from_bytes(data[i:i + 8]), data[i + 16:i + 48],
             int.from_bytes(data[i + 48:i + 56])) for i in range(0, len(data), 56)]


def check_source(source, chunks, genesis_hash, magic):
    """The source ImmutableDB folder, after a check that it holds this network's chain."""
    immutable = source / "immutable" if (source / "immutable").is_dir() else source
    marker = immutable.parent / "protocolMagicId"
    if marker.is_file() and marker.read_text().strip() != str(magic):
        raise Failure(f"{marker} does not hold {magic}")
    for chunk in range(chunks):
        for suffix in ("chunk", "primary", "secondary"):
            if not (immutable / f"{chunk:05}.{suffix}").is_file():
                raise Failure(f"{immutable} has no {chunk:05}.{suffix}")
    first = index_entries(immutable, 0)
    with open(immutable / "00000.chunk", "rb") as file:
        block = file.read(first[1][0] if len(first) > 1 else -1)
    # The first block names the Byron genesis hash as its parent. Vector mainnet and
    # testnet share the network magic, so the magic cannot tell them apart.
    if genesis_hash not in block:
        raise Failure(f"{immutable} is not the chain of this network")
    return immutable


def expected_tip(immutable, chunks):
    for chunk in reversed(range(chunks)):
        entries = index_entries(immutable, chunk)
        if entries:
            _, header_hash, slot = entries[-1]
            return slot, header_hash.hex()
    raise Failure("the chunks hold no block")


def lab_config(text):
    out, skip = [], False
    for line in text.splitlines():
        key = re.match(r"([A-Za-z_][A-Za-z0-9_-]*)\s*:", line)
        if key:
            skip = key[1] in REPLACED_KEYS
        if not skip:
            out.append(line)
    return "\n".join(out) + "\n" + LAB_KEYS


def prepare(run, config_source, immutable, chunks, magic, snapshot):
    database = run / "db"
    (database / "immutable").mkdir(parents=True)
    (database / "protocolMagicId").write_text(str(magic))
    for chunk in range(chunks):
        for suffix in ("chunk", "primary", "secondary"):
            name = f"{chunk:05}.{suffix}"
            shutil.copyfile(immutable / name, database / "immutable" / name)
    if snapshot:
        shutil.copytree(snapshot, database / "ledger")
    config = run / "config"
    shutil.copytree(config_source, config)
    published = config / "configuration.yaml"
    published.write_text(lab_config(published.read_text()))
    (run / "topology.json").write_text('{"Producers": []}\n')


def save_snapshot(taken, target):
    """Keep the node's ledger snapshot of the tip: the next run then skips the replay."""
    if target.is_dir() or not taken.is_dir():
        return
    target.parent.mkdir(exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix="stage.", dir=target.parent))
    shutil.copytree(taken, stage / taken.name)
    try:
        stage.rename(target)
    except OSError:  # another run saved it first
        shutil.rmtree(stage)


def probe(port, magic, slot, header_hash):
    """Node-to-node version 14 handshake, then ChainSync FindIntersect at one point."""
    with socket.create_connection(("127.0.0.1", port), timeout=10) as peer:
        replies = peer.makefile("rb")

        def exchange(protocol, message):
            # Mux SDU header: time, mode bit and mini-protocol number, length.
            peer.sendall(struct.pack(">IHH", 0, protocol, len(message)) + message)
            header = replies.read(8)
            return replies.read(int.from_bytes(header[6:8]))

        # MsgProposeVersions [0, {14: [magic, initiator only, peer sharing 0, no query]}]
        reply = exchange(0, b"\x82\x00\xa1\x0e\x84\x1a" + magic.to_bytes(4) + b"\xf5\x00\xf4")
        if not reply.startswith(b"\x83\x01\x0e"):  # MsgAcceptVersion [1, 14, data]
            raise Failure(f"the node refused node-to-node version 14: {reply.hex()}")
        # ChainSync MsgFindIntersect [4, [[slot, hash]]]; IntersectFound is [5, point, tip].
        reply = exchange(2, b"\x82\x04\x81\x82\x1b" + slot.to_bytes(8)
                         + b"\x58\x20" + header_hash)
        if not reply.startswith(b"\x83\x05") or header_hash not in reply:
            raise Failure(f"node-to-node ChainSync has no slot {slot}: {reply.hex()}")


def wait_ready(node, cli, run, port, magic, tip, timeout):
    """Wait until the node serves tip as its tip and answers a peer at that point."""
    path = run / "node.socket"
    deadline = time.monotonic() + timeout
    while True:
        if node.poll() is not None:
            raise Failure(f"the node stopped during startup with status {node.returncode}")
        if path.exists():
            result = subprocess.run(
                [cli, "query", "tip", "--testnet-magic", str(magic), "--socket-path", path],
                capture_output=True, text=True, timeout=30)
            if result.returncode == 0:
                local = json.loads(result.stdout)
                if (local["slot"], local["hash"]) != tip:
                    raise Failure(f"the node's tip is slot {local['slot']} {local['hash']}, "
                                  f"not slot {tip[0]} {tip[1]} of the source index")
                try:
                    probe(port, magic, tip[0], bytes.fromhex(tip[1]))
                    return local
                except ConnectionRefusedError:
                    pass
        if time.monotonic() > deadline:
            raise Failure(f"the node was not ready after {timeout} s")
        time.sleep(0.1)


def start_node(node, run, port):
    """Start the node; it shuts down cleanly when the returned pipe end closes."""
    reader, writer = os.pipe()
    with open(run / "node.log", "wb") as out:
        process = subprocess.Popen(
            [node, "run", "--config", run / "config" / "configuration.yaml",
             "--topology", run / "topology.json", "--database-path", run / "db",
             "--socket-path", run / "node.socket", "--host-addr", "127.0.0.1",
             "--port", str(port), "--shutdown-ipc", str(reader),
             "--start-as-non-producing-node"],
            cwd=run, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT,
            pass_fds=(reader,), start_new_session=True)
    os.close(reader)
    return process, writer


def stop_node(process, writer):
    started = time.monotonic()
    os.close(writer)
    try:
        process.wait(timeout=60)
    except subprocess.TimeoutExpired:
        log("the node did not stop within 60 s: kill it")
        process.kill()
        process.wait()
    log(f"node stopped with status {process.returncode} "
        f"after {time.monotonic() - started:.1f} s")


def run_command(command, env, node):
    """Run COMMAND; kill what it leaves behind. Without a terminal it gets its own group."""
    group = not os.isatty(0)
    child = subprocess.Popen(command, env=env, start_new_session=group)
    try:
        status = child.wait()
        if node.poll() is not None:
            raise Failure(f"the node stopped with status {node.returncode} "
                          "while the command ran")
        return 128 - status if status < 0 else status
    except Stop as stop:
        if child.poll() is None:
            if group:
                os.killpg(child.pid, stop.signum)
            else:
                child.send_signal(stop.signum)
            try:
                child.wait(timeout=10)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
        raise
    finally:
        if group:
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass


def serve(args, cache, binaries, config_source):
    """Runs inside the private network namespace."""
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    # --keep-caps made the capabilities ambient for ip; the node and COMMAND get none.
    ctypes.CDLL(None).prctl(47, 4, 0, 0, 0)  # PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL

    network = NETWORKS[args.network]
    node_binary, cli = binaries
    genesis = re.search(r"^ByronGenesisHash:\s*([0-9a-f]{64})\s*$",
                        (config_source / "configuration.yaml").read_text(), re.M)
    immutable = check_source(args.source, args.chunks, bytes.fromhex(genesis[1]),
                             network["magic"])
    tip = expected_tip(immutable, args.chunks)
    snapshot = cache / "snapshots" / f"{config_source.name}-{NODE_SHA256[:8]}-{tip[1]}"
    cached = snapshot.is_dir()

    run = Path(tempfile.mkdtemp(prefix="run.", dir=cache))
    node = writer = None
    status, ready = 125, False
    try:
        if len(os.fsencode(run / "node.socket")) > 107:
            raise Failure(f"{cache} is too long for a Unix socket path")
        started = time.monotonic()
        prepare(run, config_source, immutable, args.chunks, network["magic"],
                snapshot if cached else None)
        copied = time.monotonic()
        node, writer = start_node(node_binary, run, args.port)
        local = wait_ready(node, cli, run, args.port, network["magic"], tip, args.timeout)
        ready = True
        facts = {
            "profile": args.network, "magic": network["magic"], "chunks": args.chunks,
            "host": "127.0.0.1", "port": args.port, "socket": str(run / "node.socket"),
            "tip": {key: local[key] for key in ("slot", "hash", "block", "era")},
            "node_to_node_version": 14,
            "ledger": "cached snapshot" if cached else "replayed from genesis",
            "copy_seconds": round(copied - started, 2),
            "startup_seconds": round(time.monotonic() - copied, 2),
        }
        (run / "ready.json").write_text(json.dumps(facts, indent=1) + "\n")
        log(f"{args.network} ready in {facts['startup_seconds']} s ({facts['ledger']}): "
            f"tip slot {local['slot']} block {local['block']} {local['hash']} "
            f"({local['era']}), node-to-node 14")
        env = dict(os.environ)
        env.update({
            "REFERENCE_HOST": "127.0.0.1", "REFERENCE_PORT": str(args.port),
            "REFERENCE_SOCKET": str(run / "node.socket"), "REFERENCE_CLI": str(cli),
            "REFERENCE_IMMUTABLE": str(run / "db" / "immutable"),
            "REFERENCE_CONFIG": str(run / "config" / "configuration.yaml"),
            "REFERENCE_PROFILE": args.network, "REFERENCE_MAGIC": str(network["magic"]),
            "REFERENCE_TIP_SLOT": str(local["slot"]), "REFERENCE_TIP_HASH": local["hash"],
            "REFERENCE_TIP_BLOCK": str(local["block"]),
            "REFERENCE_READY": str(run / "ready.json"),
            "CARDANO_NODE_SOCKET_PATH": str(run / "node.socket"),
            "CARDANO_NODE_NETWORK_ID": "mainnet",
        })
        status = run_command(args.command, env, node)
    except Stop as stop:
        status = 128 + stop.signum
        log(f"stopped by signal {stop.signum}")
    except (Failure, OSError, subprocess.SubprocessError, ValueError, KeyError) as error:
        log(f"failed: {error}")
        if node and (run / "node.log").is_file():
            tail = (run / "node.log").read_text(errors="replace").splitlines()[-40:]
            log("end of the node log:\n" + "\n".join(tail))
    finally:
        for signum in SIGNALS:
            signal.signal(signum, signal.SIG_IGN)
        try:
            if node:
                stop_node(node, writer)
                if ready and node.returncode == 0:
                    save_snapshot(run / "db" / "ledger" / str(tip[0]), snapshot)
        finally:
            if args.keep:
                log(f"kept {run}")
            else:
                shutil.rmtree(run)
    return status


def parse_args(argv):
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--fetch", action="store_true",
                        help="fetch and verify all pinned inputs, then exit")
    parser.add_argument("--network", choices=sorted(NETWORKS))
    parser.add_argument("--source", type=Path,
                        help="closed ImmutableDB, or a database directory with immutable/")
    parser.add_argument("--chunks", type=int,
                        help="prefix chunks to serve (default: past the first Shelley block)")
    parser.add_argument("--port", type=int, default=3001)
    parser.add_argument("--timeout", type=float, default=120,
                        help="seconds to wait for readiness")
    parser.add_argument("--keep", action="store_true", help="keep the run directory")
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    if args.command[:1] == ["--"]:
        args.command = args.command[1:]
    if not args.fetch:
        if not (args.network and args.source and args.command):
            parser.error("--network, --source and a command after -- are required")
        if args.chunks is None:
            args.chunks = NETWORKS[args.network]["chunks"]
        if args.chunks < 1:
            parser.error("--chunks must be at least 1")
    return args


def main(argv):
    args = parse_args(argv)
    cache = Path(os.environ.get("MARROW_CACHE") or Path.home() / ".cache/marrow/m0")
    cache = (cache / "reference").resolve()
    try:
        names = sorted(NETWORKS) if args.fetch else [args.network]
        binaries, configs = inputs(cache, names)
        if args.fetch:
            log(f"inputs verified in {cache}")
            return 0
        if os.environ.get(NETNS_MARK) != "1":
            if subprocess.run([*UNSHARE, "true"]).returncode:
                raise Failure("cannot make a private user and network namespace")
            os.execvpe("unshare", [*UNSHARE, "--", sys.executable,
                                   os.path.abspath(__file__), *argv],
                       dict(os.environ, **{NETNS_MARK: "1"}))
        del os.environ[NETNS_MARK]
        args.source = args.source.resolve()
        return serve(args, cache, binaries, configs[args.network])
    except (Failure, OSError, subprocess.SubprocessError) as error:
        log(f"failed: {error}")
        return 125


if __name__ == "__main__":
    for signum in SIGNALS:
        signal.signal(signum, interrupt)
    try:
        sys.exit(main(sys.argv[1:]))
    except Stop as stop:
        sys.exit(128 + stop.signum)
