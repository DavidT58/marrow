#!/usr/bin/env python3
"""Run a command against a private, loopback-only reference peer: the stock cardano-node
of the network (10.5.3 for Vector, 10.1.4 for Prime, 11.2.4 for Cardano), or Dingo
0.103.3 with --node dingo (Vector only).

    reference.py --network NAME [--source DIR] [--node NODE] [--chunks N] [--port P]
                 [--profile-release] [--keep | --source-overlay] -- COMMAND [ARG]...
    reference.py --fetch

With --profile-release use the exact release in the network's launch files.
For Vector testnet this selects 10.4.1 instead of the shared 10.5.3 control.

NAME is vector-mainnet, vector-testnet, prime-mainnet, prime-testnet, cardano-mainnet or
cardano-preprod. The peer serves the first N chunks of the closed ImmutableDB at --source
(a database directory or its immutable/ folder; only read). Without --source, a Cardano
network uses its pinned public prefix (prefixes.json). cardano-node opens a copy of these
chunks; Dingo imports the copy with `dingo load`. For Cardano, the stock db-analyser first
validates every block of the copy from genesis. COMMAND runs in the private network
namespace of the peer: loopback only, no route to another host. It starts after the peer
serves the last block of the prefix over node-to-client and node-to-node.

With --source-overlay, cardano-node uses a private Linux OverlayFS copy on the same
volume instead of copying all the bytes. Keep the source closed and unchanged for the
whole run. Only regular files are allowed in the source ImmutableDB.

The command receives these variables:

    REFERENCE_HOST REFERENCE_PORT      node-to-node listener (TCP on 127.0.0.1)
    REFERENCE_SOCKET REFERENCE_CLI     node-to-client socket and a cardano-cli for it
    REFERENCE_NODE_RELEASE             cardano-node version of the selected stock tools
    REFERENCE_IMMUTABLE                a disposable copy of the stock ImmutableDB prefix
    REFERENCE_CONFIG                   the node configuration (genesis files next to it)
    REFERENCE_PROFILE REFERENCE_MAGIC  network name and magic
    REFERENCE_TIP_SLOT REFERENCE_TIP_HASH REFERENCE_TIP_BLOCK
    REFERENCE_READY                    JSON file with these facts, the node and the times

node_to_node_version in REFERENCE_READY is what a client that offers versions 14 and 15
negotiates: 14 with cardano-node 10, 15 with cardano-node 11 and with Dingo. With Dingo
the readiness check also compares the first and last blocks of each chunk with the stock
bytes over BlockFetch, and the network's stock cardano-cli reads the tip over
node-to-node. REFERENCE_CLI is 11.7 with Dingo: older releases cannot decode its local
state query replies.

The pins are fixtures/profiles/manifest.json, prefixes.json and the Dingo archive below.
Verified files come from $MARROW_CACHE/profiles when present, else they are fetched once
into $MARROW_CACHE/reference (default ~/.cache/marrow/m0). Except for Cardano, the first
cardano-node run of a prefix replays it from genesis and later runs load the node's own
ledger snapshot. Exit status: that of COMMAND, or 125 if the reference failed.

Cardano ledger states come from db-analyser only: full validation of every block from
genesis, with a state stored at the first block of each era from Shelley on and at the tip
(and, while a long validation runs, checkpoints). They are kept in reference/states and
reused only when the node release, the configuration and genesis pins, every chunk file up
to the state and the state files are unchanged.

A longer prefix than the pinned default chunks is opt-in: --chunks 209 reaches the first
Shelley block of mainnet (1.75 GB compressed, 4.8 GB unpacked); --chunks 165 reaches
Babbage and --chunks 3187 Conway on preprod (1.95 GB, 7.9 GB). Stage it first: its files
are checked against the pinned Mithril digest list and validated once.

    reference.py --fetch --network NAME --chunks N [--source DIR]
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
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

MANIFEST = Path(__file__).resolve().parents[2] / "fixtures/profiles/manifest.json"

# The stock node of each network. Vector testnet publishes node 10.4.1; the lab runs it
# with 10.5.3, the release of Vector mainnet.
NODE_RELEASES = {"vector-mainnet": "10.5.3", "vector-testnet": "10.5.3",
                 "prime-mainnet": "10.1.4", "prime-testnet": "10.1.4",
                 "cardano-mainnet": "11.2.4", "cardano-preprod": "11.2.4"}
# Chunks that reach past the first Shelley block. Prime testnet starts in Babbage; Prime
# mainnet leaves Byron in chunk 2 (first Babbage block: chunk 762); preprod in chunk 4.
# The pinned Cardano mainnet prefix is Byron only: Shelley starts at chunk 208, after
# 1.7 GB of compressed archives.
DEFAULT_CHUNKS = {"vector-mainnet": 5, "vector-testnet": 3,
                  "prime-mainnet": 3, "prime-testnet": 1,
                  "cardano-mainnet": 2, "cardano-preprod": 5}
# Networks with a pinned public prefix in prefixes.json. Their blocks did not come from a
# node of ours, so db-analyser validates them from genesis before the node opens them.
CARDANO_NETWORKS = ("cardano-mainnet", "cardano-preprod")
PREFIXES = Path(__file__).with_name("prefixes.json")
ARCHIVE_LIMIT = 64 << 20  # bytes of one compressed Mithril archive
FILE_LIMIT = 256 << 20  # bytes of one immutable file; preprod chunks reach 85 MB
DINGO_NETWORKS = ("vector-mainnet", "vector-testnet")
CLI_RELEASE = "11.2.4"  # cardano-cli 11.7, which can query Dingo
DINGO_URL = ("https://github.com/blinklabs-io/dingo/releases/download/"
             "v0.103.3/dingo-v0.103.3-linux-amd64.tar.gz")
DINGO_SHA256 = "5ed9f4b95c3dd88c5d2088d661476437da04ed79660811494e97c4bee9dba2d4"

# ImmutableDB chunks and Byron epochs of these networks have 10 k = 21,600 slots.
CHUNK_SLOTS = 21600
SUFFIXES = ("chunk", "primary", "secondary")
# Blocks compared at each end of each chunk of a Dingo import.
SAMPLE = 32
ERA_NAMES = {2: "Shelley", 3: "Allegra", 4: "Mary", 5: "Alonzo", 6: "Babbage", 7: "Conway"}
ANALYSER_RTS = ["+RTS", "-N4", "-RTS"]  # validation uses 4 cores
CHECKPOINT_CHUNKS = 50  # an interrupted validation repeats at most this many chunks

# Top-level keys of the pinned configurations that the lab replaces for cardano-node:
# monitoring listeners and verbose tracing. Consensus, ledger and protocol settings stay.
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
# The same for the configuration envelope of node 11.
LAB_TRACING = {"TraceOptions": {"": {"backends": ["Stdout HumanFormatUncoloured"],
                                     "severity": "Notice"}}}
# Dingo opens three APIs by default; the lab serves the peer protocols only.
DINGO_CONFIG = """\
plugins:
  api:
    blockfrost: {provider: builtin, config: {port: 0}}
    mesh: {provider: builtin, config: {port: 0}}
    utxorpc: {provider: builtin, config: {port: 0}}
"""
# No roots and no bootstrap peers (null turns bootstrap mode off; node 10.1.4 refuses an
# empty list without trusted local roots).
EMPTY_TOPOLOGY = {"localRoots": [], "publicRoots": [], "bootstrapPeers": None,
                  "useLedgerAfterSlot": -1}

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


def pinned(url, digest, path, shared):
    """`shared` if it holds the pinned bytes, else `path`, downloaded once."""
    for candidate in (shared, path):
        if candidate.is_file() and sha256(candidate) == digest:
            return candidate
    path.parent.mkdir(parents=True, exist_ok=True)
    part = path.with_name(path.name + ".part")
    log(f"fetch {url}")
    with urllib.request.urlopen(url, timeout=120) as response, open(part, "wb") as out:
        shutil.copyfileobj(response, out, 1 << 20)
    if sha256(part) != digest:
        raise Failure(f"wrong digest for {url}")
    part.replace(path)
    return path


def unpacked(root, name, url, digest, members):
    """A folder with the named members of a pinned archive."""
    target = root / "reference" / f"{name}-{digest[:8]}"
    if not target.is_dir():
        filename = url.rsplit("/", 1)[1]
        archive = pinned(url, digest, root / "reference/downloads" / filename,
                         root / "profiles/releases" / filename)
        stage = Path(tempfile.mkdtemp(prefix="unpack.", dir=root / "reference"))
        wanted = set(members)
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
            raise Failure(f"{filename} lacks {sorted(wanted)}")
        stage.rename(target)
    return target


def release(manifest, version):
    return next(entry for entry in manifest["releases"]
                if entry["node"] == version)["linux_x86_64"]


def config_pins(profile):
    """The pinned configuration, genesis and checkpoint files of a profile."""
    pins = [profile["config"], *profile["genesis"].values()]
    if "checkpoints" in profile:
        pins.append(profile["checkpoints"])
    return pins


def profile_files(root, profile):
    """(relative path, verified file) of the configuration, genesis and checkpoint files."""
    source = profile["source"]
    repository = source["repository"].removeprefix("https://github.com/")
    base = (f"https://raw.githubusercontent.com/{repository}/{source['commit']}/"
            f"{source['directory']}/")
    cached = root / "reference/config" / f"{profile['name']}-{source['commit'][:8]}"
    return [(pin["path"], pinned(base + pin["path"], pin["sha256"], cached / pin["path"],
                                 root / "profiles" / profile["name"] / pin["path"]))
            for pin in config_pins(profile)]


def digest_index(folder, pin):
    """{file: SHA-256} of the network's pinned Mithril digest list."""
    url, digest = pin["digests"]["url"], pin["digests"]["sha256"]
    path = folder / url.rsplit("/", 1)[1]
    pinned(url, digest, path, path)
    with subprocess.Popen(["zstd", "-dc", path], stdout=subprocess.PIPE) as unzstd:
        with tarfile.open(fileobj=unzstd.stdout, mode="r|") as tar:
            entries = json.load(tar.extractfile(tar.next()))
    digests = {entry["immutable_file_name"]: entry["digest"] for entry in entries}
    if any(digests.get(file) != value for file, value in pin["sha256"].items()):
        raise Failure(f"the digest list {url} does not match the pinned files")
    return digests


def fetch_chunks(template, folder, wanted):
    """Download the Mithril archive of each chunk with wanted files, 8 at a time, and keep
    the files that have the wanted digests."""
    def fetch(chunk):
        url = template.replace("{chunk}", chunk)
        saved = []
        with tempfile.TemporaryFile(dir=folder) as archive:
            with urllib.request.urlopen(url, timeout=120) as response:
                archive.write(response.read(ARCHIVE_LIMIT))
            archive.seek(0)
            with subprocess.Popen(["zstd", "-dc"], stdin=archive,
                                  stdout=subprocess.PIPE) as unzstd:
                with tarfile.open(fileobj=unzstd.stdout, mode="r|") as tar:
                    for member in tar:
                        file = member.name.removeprefix("immutable/")
                        if file not in wanted or member.size > FILE_LIMIT:
                            continue
                        data = tar.extractfile(member).read()
                        if hashlib.sha256(data).hexdigest() == wanted[file]:
                            (folder / f"{file}.part").write_bytes(data)
                            (folder / f"{file}.part").replace(folder / file)
                            saved.append(file)
        return saved

    chunks = sorted({file.split(".")[0] for file in wanted})
    if not chunks:
        return
    log(f"fetch {len(chunks)} chunks: {template}")
    pool = ThreadPoolExecutor(8)
    try:
        saved = {file for files in pool.map(fetch, chunks) for file in files}
    finally:
        pool.shutdown(cancel_futures=True)
    if missing := sorted(set(wanted) - saved):
        raise Failure(f"no verified download of {len(missing)} files, first {missing[:3]}")


def public_prefix(root, name, chunks, stage):
    """The pinned prefix of a Cardano network: raw ImmutableDB files from the public
    Mithril CardanoDatabase archives, each verified against its digest. The pinned default
    files are downloaded when missing. A longer prefix is downloaded only by the stage
    step, with the digests of the pinned Mithril list."""
    pin = json.loads(PREFIXES.read_bytes())[name]
    folder = root / "reference/immutable" / name / "immutable"
    folder.mkdir(parents=True, exist_ok=True)
    with open(folder.parent / "lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        wanted = pin["sha256"]
        extended = chunks * len(SUFFIXES) > len(wanted)
        if extended:
            digests = digest_index(folder.parent, pin)
            wanted = {file: digests[file] for chunk in range(chunks)
                      for file in (f"{chunk:05}.{suffix}" for suffix in SUFFIXES)}
        missing = {file: digest for file, digest in wanted.items()
                   if not ((folder / file).is_file() and sha256(folder / file) == digest)}
        if missing and extended and not stage:
            raise Failure(f"{len(missing)} files of {chunks} chunks are missing or changed: "
                          f"run reference.py --fetch --network {name} --chunks {chunks}")
        fetch_chunks(pin["url"], folder, missing)
    return folder.parent


def inputs(root, manifest, node, profile, source, chunks, stage=False, profile_release=False,
           *, tools_only=False):
    """Fetch and verify the node, the CLIs and the network files. This needs the network.

    "node" is the peer, "cli" the CLI for its socket (REFERENCE_CLI), "stock_cli" the CLI
    of the network's stock release. Without a source, the pinned prefix of a Cardano
    network becomes the source.
    """
    name = profile["name"]
    (root / "reference").mkdir(parents=True, exist_ok=True)
    with open(root / "reference/lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        version = profile["reference"]["node"] if profile_release else NODE_RELEASES[name]
        pin = release(manifest, version)
        members = ["./bin/cardano-node", "./bin/cardano-cli"]
        if name in CARDANO_NETWORKS:
            members.append("./bin/db-analyser")
        stock = unpacked(root, f"cardano-node-{version}", pin["url"], pin["sha256"], members)
        if node == "dingo":
            newer = release(manifest, CLI_RELEASE)
            newer = unpacked(root, f"cardano-cli-{CLI_RELEASE}", newer["url"],
                             newer["sha256"], ["./bin/cardano-cli"])
            dingo = unpacked(root, "dingo-0.103.3", DINGO_URL, DINGO_SHA256, ["dingo"])
            tools = {"node": dingo / "dingo", "cli": newer / "cardano-cli"}
        else:
            tools = {"node": stock / "cardano-node", "cli": stock / "cardano-cli",
                     "analyser": stock / "db-analyser"}
        tools["stock_cli"] = stock / "cardano-cli"
        tools["release"] = pin["sha256"]
        tools["node_version"] = version
        files = profile_files(root, profile)
    if not tools_only and source is None and name in CARDANO_NETWORKS:
        source = public_prefix(root, name, chunks, stage)
    return tools, files, source


def index_entries(immutable, chunk):
    """(block offset, header hash, slot or EBB epoch) of each block of a chunk."""
    data = (immutable / f"{chunk:05}.secondary").read_bytes()
    if len(data) % 56:
        raise Failure(f"chunk {chunk}: the secondary index has a partial entry")
    return [(int.from_bytes(data[i:i + 8]), data[i + 16:i + 48],
             int.from_bytes(data[i + 48:i + 56])) for i in range(0, len(data), 56)]


def block_slot(chunk, index, value):
    """The slot of a secondary index entry: an epoch boundary block opens its chunk and
    records the epoch, not the slot."""
    return value * CHUNK_SLOTS if index == 0 and value == chunk else value


def chunk_blocks(immutable, chunk):
    """((slot, header hash), block bytes) of each block of a chunk."""
    entries = index_entries(immutable, chunk)
    data = (immutable / f"{chunk:05}.chunk").read_bytes()
    ends = [offset for offset, _, _ in entries[1:]] + [len(data)]
    for index, ((offset, header_hash, value), end) in enumerate(zip(entries, ends)):
        yield (block_slot(chunk, index, value), header_hash), data[offset:end]


def of_network(first_block, profile, files):
    """Whether the first block of a chain belongs to the profile's genesis."""
    if profile["hard_fork_epochs"].get("shelley") != 0:
        # It names the Byron genesis hash as its parent. Vector mainnet and testnet share
        # the network magic, so the magic cannot tell them apart.
        return bytes.fromhex(profile["genesis"]["byron"]["hash"]) in first_block
    # No Byron block and no parent hash (Prime testnet): its issuer is a genesis pool.
    shelley = json.loads(dict(files)[profile["genesis"]["shelley"]["path"]].read_bytes())
    pools = {bytes.fromhex(pool) for pool in shelley["staking"]["pools"]}
    return any(hashlib.blake2b(first_block[at:at + 32], digest_size=28).digest() in pools
               for at in range(len(first_block) - 31))


def check_source(source, chunks, profile, files):
    """The source ImmutableDB folder, after a check that it holds this network's chain."""
    immutable = source / "immutable" if (source / "immutable").is_dir() else source
    magic = profile["network_magic"]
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
    if not of_network(block, profile, files):
        raise Failure(f"{immutable} is not the chain of {profile['name']}")
    return immutable


def expected_tip(immutable, chunks):
    """(slot, header hash) of the last block of the prefix."""
    for chunk in reversed(range(chunks)):
        entries = index_entries(immutable, chunk)
        if entries:
            _, header_hash, value = entries[-1]
            return block_slot(chunk, len(entries) - 1, value), header_hash
    raise Failure("the chunks hold no block")


def copy_chunks(immutable, target, chunks):
    target.mkdir(parents=True)
    for chunk in range(chunks):
        for suffix in ("chunk", "primary", "secondary"):
            name = f"{chunk:05}.{suffix}"
            shutil.copyfile(immutable / name, target / name)


def _overlay_chunks(immutable, target, chunks):
    """Present just this prefix. Writes and the names we hide go to the private upper layer."""
    if immutable.stat().st_dev != target.parent.parent.stat().st_dev:
        raise Failure("the source and the reference lab must share one file system for --source-overlay")
    if any(c in str(path) for path in (immutable, target) for c in ":,\\"):
        raise Failure("an overlay path cannot contain a colon, comma or backslash")
    upper, work = target.parent / "upper", target.parent / "work"
    target.mkdir(parents=True)
    upper.mkdir()
    work.mkdir()
    # Make the mount private even if the caller already entered a network namespace.
    os.unshare(os.CLONE_NEWNS)
    libc = ctypes.CDLL(None, use_errno=True)
    private = 1 << 18 | 1 << 14  # MS_PRIVATE | MS_REC
    if libc.mount(None, b"/", None, ctypes.c_ulong(private), None):
        raise Failure(f"private mounts: {os.strerror(ctypes.get_errno())}")
    options = f"userxattr,lowerdir={immutable},upperdir={upper},workdir={work}"
    if libc.mount(b"overlay", os.fsencode(target), b"overlay", ctypes.c_ulong(0), os.fsencode(options)):
        raise Failure(f"mount source overlay: {os.strerror(ctypes.get_errno())}")
    # A symlink could redirect a write outside the disposable layer.
    with os.scandir(target) as entries:
        hidden = []
        for entry in entries:
            if not entry.is_file(follow_symlinks=False):
                raise Failure(f"not a regular immutable file: {entry.name}")
            match = re.fullmatch(r"([0-9]{5})\.(chunk|primary|secondary)", entry.name)
            if not match or int(match[1]) >= chunks:
                hidden.append(entry.path)
    for path in hidden:
        os.unlink(path)


def without_keys(text, replaced):
    """The flat YAML `text` without the top-level keys of `replaced` and their values."""
    out, skip = [], False
    for line in text.splitlines():
        key = re.match(r"([A-Za-z_][A-Za-z0-9_-]*)\s*:", line)
        if key:
            skip = key[1] in replaced
        if not skip:
            out.append(line)
    return "\n".join(out) + "\n"


def lab_config(text):
    if text.lstrip().startswith("{"):  # the configuration envelope of node 11
        config = json.loads(text)
        config["Configuration"]["HermodTracing"] = LAB_TRACING
        return json.dumps(config, indent=1) + "\n"
    return without_keys(text, REPLACED_KEYS) + LAB_KEYS


def era_starts(immutable, chunks):
    """(era, slot, header hash) of the first block of each era from Shelley on."""
    starts, era = [], 1
    for chunk in range(chunks):
        entries = index_entries(immutable, chunk)
        if not entries:
            continue
        with open(immutable / f"{chunk:05}.chunk", "rb") as file:
            def era_at(offset):  # a block is the CBOR array [era, block]
                file.seek(offset + 1)
                return file.read(1)[0]

            if era_at(entries[-1][0]) <= era:
                continue
            for index, (offset, header_hash, value) in enumerate(entries):
                if era_at(offset) > era:
                    era = era_at(offset)
                    starts.append((era, block_slot(chunk, index, value), header_hash))
    return starts


def file_digests(folder):
    return {str(path.relative_to(folder)): sha256(path)
            for path in sorted(folder.rglob("*")) if path.is_file()}


def binding(inputs):
    """The identity of a ledger state: what it was computed from and at which slot."""
    return hashlib.sha256(json.dumps(inputs, sort_keys=True).encode()).hexdigest()


def cached_state(states, inputs_at, tip_slot, ledger):
    """Copy the newest unchanged cached state of this prefix into ledger; (slot, cache
    entry, checkpoint), or Nones."""
    for record_path in sorted(states.glob("[0-9]*/validated.json"), reverse=True):  # by slot
        entry = record_path.parent
        try:
            record = json.loads(record_path.read_bytes())
            slot = record["inputs"]["slot"]
            if slot > tip_slot or record["inputs"] != inputs_at(slot):
                continue
            taken = ledger / f"{slot}_db-analyser"
            shutil.copytree(entry / taken.name, taken)
            if file_digests(taken) == record["state"]:
                return slot, entry, record["checkpoint"]
        except (FileNotFoundError, shutil.Error):  # another run pruned or replaced it
            pass
        shutil.rmtree(ledger, ignore_errors=True)
    return None, None, False


def save_state(states, inputs, taken, seconds, checkpoint):
    """Copy a validated state into the cache; the cache entry."""
    target = states / f"{inputs['slot']:012}-{binding(inputs)[:20]}"
    stage = Path(tempfile.mkdtemp(prefix="stage.", dir=states))
    shutil.copytree(taken, stage / taken.name)
    record = {"inputs": inputs, "state": file_digests(stage / taken.name),
              "checkpoint": checkpoint, "validation_seconds": round(seconds, 2)}
    (stage / "validated.json").write_text(json.dumps(record, indent=1) + "\n")
    shutil.rmtree(target, ignore_errors=True)  # a damaged entry for the same inputs
    try:
        stage.rename(target)
    except OSError:  # another run saved it first
        shutil.rmtree(stage)
    return target


def validated_ledger(root, profile, tools, config, database, chunks, tip_slot):
    """Leave in database/ledger the ledger state at tip_slot that the stock db-analyser
    computes with full validation of every block from genesis.

    A cached state is used only when the node release, the configuration and genesis pins,
    every chunk file up to its slot and its own files are unchanged. Validation resumes at
    the newest such state. It keeps a state at the first block of each era from Shelley on
    and at the tip; a checkpoint every CHECKPOINT_CHUNKS chunks only lasts until the next
    state. Returns (seconds spent, binding of the tip state)."""
    immutable = database / "immutable"
    files = {file: sha256(immutable / file) for chunk in range(chunks)
             for file in (f"{chunk:05}.{suffix}" for suffix in SUFFIXES)}
    pins = {pin["path"]: pin["sha256"] for pin in config_pins(profile)}

    def inputs_at(slot):
        return {"node": tools["release"], "config": pins, "slot": slot,
                "chunks": {file: digest for file, digest in files.items()
                           if int(file[:5]) <= slot // CHUNK_SLOTS}}

    states = root / "reference/states" / profile["name"]
    states.mkdir(parents=True, exist_ok=True)
    ledger = database / "ledger"
    slot, entry, checkpoint = cached_state(states, inputs_at, tip_slot, ledger)
    superseded = entry if checkpoint else None
    kept = {start for _, start, _ in era_starts(immutable, chunks)} | {tip_slot}
    checkpoints = {block_slot(chunk, len(entries) - 1, entries[-1][2])
                   for chunk in range(CHECKPOINT_CHUNKS - 1, chunks, CHECKPOINT_CHUNKS)
                   if (entries := index_entries(immutable, chunk))}
    scope = ["--db-validation", "validate-all-blocks"]
    seconds = 0
    for target in sorted(t for t in kept | checkpoints if slot is None or t > slot):
        started = time.monotonic()
        resume = [] if slot is None else ["--analyse-from", str(slot)]
        with open(database.parent / "validate.log", "ab") as out:
            subprocess.run(
                ["setpriv", "--pdeathsig", "KILL", "--", "nice", tools["analyser"],
                 "--db", database, "--config", config, "--full-ledger-validation",
                 "--store-ledger", str(target), *resume, *scope, *ANALYSER_RTS],
                cwd=database.parent, stdin=subprocess.DEVNULL, stdout=out,
                stderr=subprocess.STDOUT, check=True)
        # db-analyser exits 0 at an invalid block: it stores the state before that block.
        taken = ledger / f"{target}_db-analyser"
        if not taken.is_dir():
            raise Failure(f"db-analyser did not validate the blocks up to slot {target}")
        spent = time.monotonic() - started
        entry = save_state(states, inputs_at(target), taken, spent, target not in kept)
        if superseded:
            shutil.rmtree(superseded, ignore_errors=True)
        superseded = entry if target not in kept else None
        if slot is not None:
            shutil.rmtree(ledger / f"{slot}_db-analyser")
        slot, scope = target, []
        seconds += spent
        log(f"validated from genesis up to slot {target} ({spent:.0f} s)")
    return round(seconds, 2), binding(inputs_at(tip_slot))


def cbor_point(point):
    slot, header_hash = point
    return b"\x82\x1b" + slot.to_bytes(8) + b"\x58\x20" + header_hash


class Client:
    """Node-to-node checks with one data protocol active at a time.
    KeepAlive runs independently, even while a peer serves a continuous chain."""

    def __init__(self, port, magic):
        self.socket = socket.create_connection(("127.0.0.1", port), timeout=30)
        self.replies = self.socket.makefile("rb")
        self.blocks = bytearray()
        # MsgProposeVersions [0, {14: data, 15: data}]; data = [magic, initiator only,
        # no peer sharing, no query].
        data = b"\x84\x1a" + magic.to_bytes(4) + b"\xf5\x00\xf4"
        self.send(0, b"\x82\x00\xa2\x0e" + data + b"\x0f" + data)
        reply = self.sdu(0)
        if not reply.startswith(b"\x83\x01"):  # MsgAcceptVersion [1, version, data]
            raise Failure(f"the peer refused node-to-node 14 and 15: {reply.hex()}")
        self.version = reply[2]
        self.ping_at = time.monotonic() + 10
        self.cookie = 0
        self.pong = b""

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.replies.close()
        self.socket.close()

    def send(self, protocol, message):
        # Mux SDU header: time, mode bit and mini-protocol number, length.
        self.socket.sendall(struct.pack(">IHH", 0, protocol, len(message)) + message)

    def sdu(self, protocol):
        while True:
            if protocol and time.monotonic() >= self.ping_at:
                if self.pong:
                    raise Failure("the peer did not answer KeepAlive within 30 s")
                # A cookie below 24 encodes in one byte. Only one can be in flight.
                self.cookie = (self.cookie + 1) % 24
                self.send(8, bytes((0x82, 0, self.cookie)))
                self.pong = bytes((0x82, 1, self.cookie))
                self.ping_at = time.monotonic() + 30
            header = self.replies.read(8)
            if len(header) != 8:
                raise Failure("the peer closed during a mux header")
            _, channel, size = struct.unpack(">IHH", header)
            data = self.replies.read(size)
            if not size or len(data) != size:
                raise Failure("the peer closed during a mux segment")
            if channel == 0x8000 | protocol:
                return data
            if channel != 0x8008 or not protocol:
                raise Failure(f"unexpected mux channel {channel:#06x} while reading protocol {protocol}")
            if not self.pong.startswith(data):
                raise Failure("unexpected KeepAlive reply or wrong cookie")
            self.pong = self.pong[len(data):]
            if not self.pong:
                self.ping_at = time.monotonic() + 10

    def find_intersect(self, point):
        """ChainSync MsgFindIntersect [4, [point]]; IntersectFound is [5, point, tip]."""
        self.send(2, b"\x82\x04\x81" + cbor_point(point))
        reply = self.sdu(2)
        if not reply.startswith(b"\x83\x05") or point[1] not in reply:
            raise Failure(f"node-to-node ChainSync has no slot {point[0]}: {reply.hex()}")

    def take(self, count):
        """The next bytes of the BlockFetch stream; messages may span SDUs."""
        while len(self.blocks) < count:
            payload = self.sdu(3)
            self.blocks += payload
        out = bytes(self.blocks[:count])
        del self.blocks[:count]
        return out

    def fetch(self, first, last):
        """BlockFetch MsgRequestRange: the serialised blocks from first to last."""
        self.send(3, b"\x83\x00" + cbor_point(first) + cbor_point(last))
        reply = self.take(2)
        if reply != b"\x81\x02":  # MsgStartBatch
            raise Failure(f"BlockFetch from slot {first[0]} answered {reply.hex()}")
        while (reply := self.take(2)) == b"\x82\x04":  # MsgBlock [4, #6.24(bytes)]
            if self.take(2) != b"\xd8\x18":
                raise Failure("BlockFetch sent a block without tag 24")
            length = self.take(1)[0] & 31
            if length >= 24:
                length = int.from_bytes(self.take(1 << (length - 24)))
            yield self.take(length)
        if reply != b"\x81\x05":  # MsgBatchDone
            raise Failure(f"BlockFetch ended with {reply.hex()}")


def compare_blocks(client, immutable, chunks):
    """Fetch the blocks at both ends of each chunk; they must be the stock bytes."""
    count = 0
    for chunk in range(chunks):
        blocks = list(chunk_blocks(immutable, chunk))
        ends = (blocks[:SAMPLE], blocks[-SAMPLE:]) if len(blocks) > 2 * SAMPLE else (blocks,)
        for part in filter(None, ends):
            if list(client.fetch(part[0][0], part[-1][0])) != [body for _, body in part]:
                raise Failure(f"blocks of chunk {chunk} differ from the stock bytes")
            count += len(part)
    return count


class Peer:
    """A reference node process in the run directory."""

    process = None
    logs = ()

    def __init__(self, run, tools, port, profile, files, chunks, tip):
        self.run, self.binary, self.cli = run, tools["node"], tools["cli"]
        self.tools = tools
        self.port, self.profile, self.files = port, profile, files
        self.chunks, self.tip = chunks, tip
        self.magic = profile["network_magic"]
        self.socket = run / "node.socket"
        self.config = run / "config" / profile["config"]["path"]

    def copy_config(self):
        for relative, path in self.files:
            target = self.run / "config" / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, target)

    def spawn(self, argv, name, **options):
        with open(self.run / name, "wb") as out:
            self.process = subprocess.Popen(
                argv, cwd=self.run, stdin=subprocess.DEVNULL, stdout=out,
                stderr=subprocess.STDOUT, start_new_session=True, **options)

    def check_alive(self):
        if self.process.poll() is not None:
            raise Failure(f"{self.name} stopped with status {self.process.returncode}")

    def poll(self, timeout, check):
        """check() until it returns a value, while the node runs."""
        deadline = time.monotonic() + timeout
        while True:
            self.check_alive()
            value = check()
            if value is not None:
                return value
            if time.monotonic() > deadline:
                raise Failure(f"{self.name} was not ready after {timeout} s")
            time.sleep(0.1)

    def query_tip(self):
        """The node-to-client tip, or None while the node is not ready."""
        if not self.socket.exists():
            return None
        network = (["--mainnet"] if self.profile["network_id"] == "Mainnet"
                   else ["--testnet-magic", str(self.magic)])
        result = subprocess.run(
            [self.cli, "query", "tip", *network, "--socket-path", self.socket],
            capture_output=True, text=True, timeout=30)
        return json.loads(result.stdout) if result.returncode == 0 else None

    def point(self, tip):
        return tip["slot"], bytes.fromhex(tip["hash"])

    def wrong_tip(self, slot, header_hash, kind):
        return Failure(f"{self.name} serves slot {slot} {header_hash.hex()} over {kind}, "
                       f"not slot {self.tip[0]} {self.tip[1].hex()} of the source index")

    def connect(self):
        try:
            return Client(self.port, self.magic)
        except ConnectionRefusedError:
            return None


class CardanoNode(Peer):
    """The stock node opens a copy of the chunks and replays them, or loads a ledger state:
    its own snapshot, or for Cardano the state that db-analyser validated."""

    logs = ("validate.log", "node.log")
    ipc = None
    ready = False
    source_overlay = False

    def __init__(self, root, *args):
        super().__init__(*args)
        self.root = root
        self.name = f"cardano-node {self.tools['node_version']}"
        self.immutable = self.run / "db" / "immutable"
        self.validate = self.profile["name"] in CARDANO_NETWORKS
        self.snapshot = (root / "reference/snapshots" /
                         f"{self.profile['name']}-{self.profile['source']['commit'][:8]}-"
                         f"{self.binary.parent.name.rsplit('-', 1)[1]}-{self.tip[1].hex()}")

    def prepare(self, immutable):
        """The database of the run, a copy of the chunks, and its configuration."""
        database = self.run / "db"
        if self.source_overlay:
            _overlay_chunks(immutable, self.immutable, self.chunks)
        else:
            copy_chunks(immutable, self.immutable, self.chunks)
        (database / "protocolMagicId").write_text(str(self.magic))
        self.copy_config()
        self.config.write_text(lab_config(self.config.read_text()))
        return database

    def start(self, immutable, timeout):
        database = self.prepare(immutable)
        if self.validate:
            seconds, state = validated_ledger(self.root, self.profile, self.tools,
                                              self.config, database, self.chunks,
                                              self.tip[0])
            # The digests bind every chunk to the validated state: skip the node's pass.
            (database / "clean").touch()
            facts = {"ledger": "state validated from genesis by db-analyser",
                     "validation_seconds": seconds, "validated_state": state}
        else:
            cached = self.snapshot.is_dir()
            if cached:
                shutil.copytree(self.snapshot, database / "ledger")
            facts = {"ledger": "cached snapshot" if cached else "replayed from genesis"}
        topology = EMPTY_TOPOLOGY if self.profile["peers"] == "p2p" else {"Producers": []}
        (self.run / "topology.json").write_text(json.dumps(topology) + "\n")
        reader, self.ipc = os.pipe()  # the node shuts down cleanly when ipc closes
        self.spawn([self.binary, "run", "--config", self.config,
                    "--topology", self.run / "topology.json", "--database-path", database,
                    "--socket-path", self.socket, "--host-addr", "127.0.0.1",
                    "--port", str(self.port), "--shutdown-ipc", str(reader)],
                   "node.log", pass_fds=(reader,))  # no keys, so no block production
        os.close(reader)
        local = self.poll(timeout, self.query_tip)
        if self.point(local) != self.tip:
            raise self.wrong_tip(*self.point(local), "node-to-client")
        with self.poll(timeout, self.connect) as client:
            client.find_intersect(self.tip)
            version = client.version
        self.ready = True
        return local, version, facts

    def stop(self):
        if self.process is None:
            return
        started = time.monotonic()
        os.close(self.ipc)
        try:
            self.process.wait(timeout=60)
        except subprocess.TimeoutExpired:
            log(f"{self.name} did not stop within 60 s: kill it")
            self.process.kill()
            self.process.wait()
        log(f"{self.name} stopped with status {self.process.returncode} "
            f"after {time.monotonic() - started:.1f} s")
        if self.ready and self.process.returncode == 0 and not self.validate:
            self.save_snapshot()

    def save_snapshot(self):
        """Keep the node's ledger snapshot of the tip: the next run skips the replay."""
        # A folder since node 10.5, a file before.
        taken = self.run / "db" / "ledger" / str(self.tip[0])
        if self.snapshot.is_dir() or not taken.exists():
            return
        self.snapshot.parent.mkdir(exist_ok=True)
        stage = Path(tempfile.mkdtemp(prefix="stage.", dir=self.snapshot.parent))
        if taken.is_dir():
            shutil.copytree(taken, stage / taken.name)
        else:
            shutil.copyfile(taken, stage / taken.name)
        try:
            stage.rename(self.snapshot)
        except OSError:  # another run saved it first
            shutil.rmtree(stage)


class Dingo(Peer):
    """Dingo imports a copy of the chunks with `dingo load`, then serves its database."""

    logs = ("load.log", "serve.log")

    def __init__(self, root, *args):
        super().__init__(*args)
        result = subprocess.run([self.binary, "version"], capture_output=True, text=True,
                                timeout=30)
        self.name = f"dingo {result.stdout.strip()}"
        self.immutable = self.run / "source" / "immutable"

    def start(self, immutable, timeout):
        copy_chunks(immutable, self.immutable, self.chunks)
        self.copy_config()
        (self.run / "dingo.yaml").write_text(DINGO_CONFIG)
        (self.run / "topology.json").write_text(json.dumps(EMPTY_TOPOLOGY) + "\n")
        common = ["--config", self.run / "dingo.yaml", "--network", self.profile["name"],
                  "--cardano-config", self.config, "--data-dir", self.run / "db",
                  "--topology", self.run / "topology.json"]
        # No CARDANO_ or DINGO_ settings of the caller; Dingo's HOME is the run folder.
        env = {"PATH": os.defpath, "HOME": str(self.run)}
        started = time.monotonic()
        with open(self.run / "load.log", "wb") as out:
            loaded = subprocess.run(
                ["setpriv", "--pdeathsig", "KILL", "--", self.binary, "load", *common,
                 self.immutable], cwd=self.run, env=env, stdin=subprocess.DEVNULL,
                stdout=out, stderr=subprocess.STDOUT, timeout=timeout)
        if loaded.returncode:
            raise Failure(f"dingo load failed with status {loaded.returncode}")
        load_seconds = time.monotonic() - started
        self.spawn(["setpriv", "--pdeathsig", "TERM", "--", self.binary, "serve", *common,
                    "--bind-addr", "127.0.0.1", "--port", str(self.port),
                    "--socket-path", self.socket, "--metrics-port", "0",
                    "--health-port", "0", "--peer-sharing=false"], "serve.log", env=env)

        def at_tip():
            local = self.query_tip()
            return local if local and self.point(local) == self.tip else None

        local = self.poll(timeout, at_tip)
        with self.poll(timeout, self.connect) as client:
            client.find_intersect(self.tip)
            compared = compare_blocks(client, self.immutable, self.chunks)
            version = client.version
        served = self.stock_client_tip()
        if served != self.tip:
            raise self.wrong_tip(*served, "node-to-node with cardano-cli")
        return local, version, {"ledger": "imported by dingo load",
                                "load_seconds": round(load_seconds, 2),
                                "compared_blocks": compared}

    def stock_client_tip(self):
        """The tip that the network's stock cardano-cli reads over node-to-node."""
        # cardano-cli 11.7 prints hash bytes below 0x10 without the zero, so ask the stock
        # release. Its ping takes 5 s.
        result = subprocess.run(
            [self.tools["stock_cli"], "ping", "--host", "127.0.0.1", "--port", str(self.port),
             "--magic", str(self.magic), "--count", "1", "--tip", "--json"],
            capture_output=True, text=True, timeout=30, check=True)
        # Several JSON objects, some behind an address prefix.
        decoder, at = json.JSONDecoder(), 0
        while (at := result.stdout.find("{", at)) >= 0:
            value, at = decoder.raw_decode(result.stdout, at)
            if "tip" in value:
                served = value["tip"][0]
                return served["slotNo"], bytes.fromhex(served["hash"])
        raise Failure(f"cardano-cli ping reported no tip: {result.stdout}")

    def stop(self):
        if self.process is None:
            return
        started = time.monotonic()
        self.process.terminate()
        try:
            self.process.wait(timeout=60)
        except subprocess.TimeoutExpired:
            log(f"{self.name} did not stop within 60 s: kill it")
            self.process.kill()
            self.process.wait()
        log(f"{self.name} stopped with status {self.process.returncode} "
            f"after {time.monotonic() - started:.1f} s")


PEERS = {"cardano-node": CardanoNode, "dingo": Dingo}


def run_command(command, env, peer):
    """Run COMMAND; kill what it leaves behind. Without a terminal it gets its own group."""
    group = not os.isatty(0)
    child = subprocess.Popen(command, env=env, start_new_session=group)
    try:
        status = child.wait()
        peer.check_alive()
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


def log_tails(run, names):
    for name in names:
        if (run / name).is_file():
            tail = (run / name).read_text(errors="replace").splitlines()[-40:]
            log(f"end of {name}:\n" + "\n".join(tail))


def stage(args, root, profile, tools, files, source):
    """Validate the staged Cardano prefix now, so that later runs find its ledger state,
    and print the first block of each era and the tip."""
    immutable = check_source(source, args.chunks, profile, files)
    tip = expected_tip(immutable, args.chunks)
    run = Path(tempfile.mkdtemp(prefix="run.", dir=root / "reference"))
    try:
        node = CardanoNode(root, run, tools, args.port, profile, files, args.chunks, tip)
        database = node.prepare(immutable)
        _, state = validated_ledger(root, profile, tools, node.config, database,
                                    args.chunks, tip[0])
        for era, slot, header_hash in era_starts(node.immutable, args.chunks):
            log(f"first {ERA_NAMES[era]} block: slot {slot} {header_hash.hex()}")
        log(f"{args.chunks} chunks in {immutable}: tip slot {tip[0]} {tip[1].hex()}, "
            f"validated state {state}")
        return 0
    except (Failure, OSError, subprocess.SubprocessError):
        log_tails(run, ["validate.log"])
        raise
    finally:
        shutil.rmtree(run)


def activate_loopback():
    """Bring up only the private loopback of a fresh network namespace."""
    if {name for _, name in socket.if_nameindex()} != {"lo"}:
        raise Failure("the lab requires an isolated network namespace")
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    # --keep-caps made the capabilities ambient for ip; the node and COMMAND get none.
    ctypes.CDLL(None).prctl(47, 4, 0, 0, 0)  # PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL


def serve(args, root, profile, tools, files):
    """Runs inside the private network namespace."""
    activate_loopback()

    immutable = check_source(args.source, args.chunks, profile, files)
    tip = expected_tip(immutable, args.chunks)
    run = Path(tempfile.mkdtemp(prefix="run.", dir=root / "reference"))
    peer = None
    status = 125
    try:
        if len(os.fsencode(run / "node.socket")) > 107:
            raise Failure(f"{root} is too long for a Unix socket path")
        peer = PEERS[args.node](root, run, tools, args.port, profile, files, args.chunks, tip)
        if args.source_overlay:
            peer.source_overlay = True
        started = time.monotonic()
        local, version, facts = peer.start(immutable, args.timeout)
        facts = {
            "node": peer.name, "profile": args.network, "magic": peer.magic,
            "chunks": args.chunks, "host": "127.0.0.1", "port": args.port,
            "source_overlay": args.source_overlay,
            "socket": str(peer.socket),
            "tip": {key: local[key] for key in ("slot", "hash", "block", "era")},
            "node_to_node_version": version, **facts,
            "startup_seconds": round(time.monotonic() - started, 2),
        }
        (run / "ready.json").write_text(json.dumps(facts, indent=1) + "\n")
        log(f"{args.network} ready in {facts['startup_seconds']} s ({peer.name}, "
            f"{facts['ledger']}): tip slot {local['slot']} block {local['block']} "
            f"{local['hash']} ({local['era']}), node-to-node {version}")
        env = dict(os.environ)
        env.update({
            "REFERENCE_HOST": "127.0.0.1", "REFERENCE_PORT": str(args.port),
            "REFERENCE_SOCKET": str(peer.socket), "REFERENCE_CLI": str(peer.cli),
            "REFERENCE_NODE_RELEASE": tools["node_version"],
            "REFERENCE_IMMUTABLE": str(peer.immutable),
            "REFERENCE_CONFIG": str(peer.config),
            "REFERENCE_PROFILE": args.network, "REFERENCE_MAGIC": str(peer.magic),
            "REFERENCE_TIP_SLOT": str(local["slot"]), "REFERENCE_TIP_HASH": local["hash"],
            "REFERENCE_TIP_BLOCK": str(local["block"]),
            "REFERENCE_READY": str(run / "ready.json"),
            "CARDANO_NODE_SOCKET_PATH": str(peer.socket),
            "CARDANO_NODE_NETWORK_ID": ("mainnet" if profile["network_id"] == "Mainnet"
                                        else str(peer.magic)),
        })
        status = run_command(args.command, env, peer)
    except Stop as stop:
        status = 128 + stop.signum
        log(f"stopped by signal {stop.signum}")
    except (Failure, OSError, subprocess.SubprocessError, ValueError, KeyError) as error:
        log(f"failed: {error}")
        if peer:
            log_tails(run, peer.logs)
    finally:
        for signum in SIGNALS:
            signal.signal(signum, signal.SIG_IGN)
        try:
            if peer:
                peer.stop()
        finally:
            if args.source_overlay and peer and peer.immutable.is_mount():
                libc = ctypes.CDLL(None, use_errno=True)
                if libc.umount2(os.fsencode(peer.immutable), 2):  # MNT_DETACH
                    raise Failure(f"detach source overlay: {os.strerror(ctypes.get_errno())}")
            if args.keep:
                log(f"kept {run}")
            else:
                shutil.rmtree(run)
    return status


def parse_args(argv):
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--fetch", action="store_true",
                        help="fetch and verify all pinned inputs, then exit; with "
                             "--network cardano-* --chunks N: stage and validate N chunks")
    parser.add_argument("--node", choices=sorted(PEERS), default="cardano-node")
    parser.add_argument("--profile-release", action="store_true",
                        help="use the node release in the profile instead of the shared lab release")
    parser.add_argument("--network", choices=sorted(NODE_RELEASES))
    parser.add_argument("--source", type=Path,
                        help="closed ImmutableDB, or a database directory with immutable/ "
                             "(default for cardano-*: the pinned public prefix)")
    parser.add_argument("--chunks", type=int,
                        help="prefix chunks to serve (default: past the first Shelley block)")
    parser.add_argument("--port", type=int, default=3001)
    parser.add_argument("--timeout", type=float, default=120,
                        help="seconds for the Dingo import and for readiness")
    storage = parser.add_mutually_exclusive_group()
    storage.add_argument("--keep", action="store_true", help="keep the run directory")
    storage.add_argument("--source-overlay", action="store_true",
                         help="use a private copy-on-write view of the stopped source on the cache volume")
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    if args.command[:1] == ["--"]:
        args.command = args.command[1:]
    if args.source_overlay and (args.fetch or args.node != "cardano-node"):
        parser.error("--source-overlay requires a cardano-node run")
    if args.profile_release and (args.node != "cardano-node" or args.fetch):
        parser.error("--profile-release requires a cardano-node run")
    if args.fetch and args.chunks is not None:
        if args.network not in CARDANO_NETWORKS:
            parser.error("--fetch --chunks stages a cardano-* prefix: give --network")
    elif not args.fetch:
        if not (args.network and args.command):
            parser.error("--network and a command after -- are required")
        if args.source is None and args.network not in CARDANO_NETWORKS:
            parser.error(f"--source is required for {args.network}")
        if args.node == "dingo" and args.network not in DINGO_NETWORKS:
            parser.error("--node dingo serves the Vector networks only")
        if args.chunks is None:
            args.chunks = DEFAULT_CHUNKS[args.network]
    if args.chunks is not None and args.chunks < 1:
        parser.error("--chunks must be at least 1")
    return args


def main(argv):
    args = parse_args(argv)
    root = Path(os.environ.get("MARROW_CACHE") or Path.home() / ".cache/marrow/m0").resolve()
    try:
        manifest = json.loads(MANIFEST.read_bytes())
        profiles = {entry["name"]: entry for entry in manifest["profiles"]}
        if args.fetch and args.chunks is not None:
            tools, files, source = inputs(root, manifest, "cardano-node",
                                          profiles[args.network], args.source,
                                          args.chunks, stage=True)
            return stage(args, root, profiles[args.network], tools, files, source.resolve())
        if args.fetch:
            for network in NODE_RELEASES:
                for node in PEERS:
                    if node != "dingo" or network in DINGO_NETWORKS:
                        inputs(root, manifest, node, profiles[network], None,
                               DEFAULT_CHUNKS[network])
            log(f"inputs verified in {root}")
            return 0
        tools, files, source = inputs(root, manifest, args.node, profiles[args.network],
                                      args.source, args.chunks, profile_release=args.profile_release)
        if os.environ.get(NETNS_MARK) != "1":
            if subprocess.run([*UNSHARE, "true"]).returncode:
                raise Failure("cannot make a private user and network namespace")
            os.execvpe("unshare", [*UNSHARE, "--", sys.executable,
                                   os.path.abspath(__file__), *argv],
                       dict(os.environ, **{NETNS_MARK: "1"}))
        del os.environ[NETNS_MARK]
        lock_source = args.source_overlay and args.source is None
        args.source = source.resolve()
        if lock_source:
            # A concurrent --fetch must not extend the lower layer while it is mounted.
            with open(args.source / "lock", "rb") as lock:
                fcntl.flock(lock, fcntl.LOCK_SH)
                return serve(args, root, profiles[args.network], tools, files)
        return serve(args, root, profiles[args.network], tools, files)
    except (Failure, OSError, subprocess.SubprocessError, KeyError, ValueError,
            tarfile.TarError) as error:
        log(f"failed: {error}")
        return 125


if __name__ == "__main__":
    for signum in SIGNALS:
        signal.signal(signum, interrupt)
    try:
        sys.exit(main(sys.argv[1:]))
    except Stop as stop:
        sys.exit(128 + stop.signum)
