#!/usr/bin/env python3
"""Captures the chain dependent state of the stock node for the pkg/chainanswers tests.

    reference.py --network NAME --source DIR --chunks N -- python3 capture.py OUT.json
    reference.py --network prime-testnet --source DIR --chunks N -- \\
        python3 capture.py --origin OUT.json
    reference.py --network NAME --source DIR --chunks N -- \\
        python3 capture.py --patched SNAPSHOT COUNTERS OUT.json
    capture.py --prefix SOURCE DEST CHUNKS BLOCKS

The first form runs as the COMMAND of tools/reference/reference.py. It writes the tip and the
result bytes of DebugChainDepState ([13]) and of GetCBOR of it ([9, [13]]), each without the
era wrapper of QueryIfCurrent. With --origin it starts a second node with an empty database
and the configuration of the run, and captures that node at the origin.

No chain of these networks had more than 23 certificate counters while it ran TPraos, so
--patched asks the node to encode such a state: it starts a second node on a copy of the run's
chunks and of SNAPSHOT, a ledger state of their tip (a file of node 10.1.4, the folder that
node 10.5.3 or the db-analyser of 11.2.4 writes), in whose chain state made-up counters bring
the number to COUNTERS. The
capture has no hash: it is no point of a chain.

--prefix writes to DEST/immutable the first CHUNKS chunks of the ImmutableDB at SOURCE, the
last one cut to BLOCKS blocks, so that the node serves a short prefix; DEST/blocks has the
same blocks, one after the other.
"""

import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools/state"))
import n2c  # noqa: E402

RELEASES = {"vector-mainnet": "10.5.3", "vector-testnet": "10.5.3",
            "prime-mainnet": "10.1.4", "prime-testnet": "10.1.4",
            "cardano-mainnet": "11.2.4", "cardano-preprod": "11.2.4"}


def cut(immutable, chunk, blocks):
    """The files of `chunk` cut to its first `blocks` blocks: primary, secondary, data."""
    primary, secondary, data = (
        (immutable / f"{chunk:05}.{suffix}").read_bytes()
        for suffix in ("primary", "secondary", "chunk"))
    end = blocks * 56
    if len(secondary) < end:
        raise SystemExit(f"chunk {chunk} has {len(secondary) // 56} blocks")
    offsets = [struct.unpack_from(">I", primary, at)[0] for at in range(1, len(primary), 4)]
    size = len(data) if len(secondary) == end else int.from_bytes(secondary[end:end + 8])
    return primary[:1 + 4 * (offsets.index(end) + 1)], secondary[:end], data[:size]


def prefix(source, target, chunks, blocks):
    immutable = source / "immutable" if (source / "immutable").is_dir() else source
    out = target / "immutable"
    out.mkdir(parents=True)
    with open(target / "blocks", "wb") as joined:
        for chunk in range(chunks):
            count = blocks if chunk == chunks - 1 else \
                (immutable / f"{chunk:05}.secondary").stat().st_size // 56
            for suffix, content in zip(("primary", "secondary", "chunk"),
                                       cut(immutable, chunk, count)):
                (out / f"{chunk:05}.{suffix}").write_bytes(content)
            joined.write((out / f"{chunk:05}.chunk").read_bytes())


def capture(out, socket, patched=False):
    network = os.environ["REFERENCE_PROFILE"]
    release = RELEASES[network]
    # Node 11.2.4 serves only version 23; 10.x serves 16.
    version = 23 if release.startswith("11.") else 16
    with n2c.Client(socket, int(os.environ["REFERENCE_MAGIC"]), timeout=600,
                    version=version) as node:
        era = n2c.ERAS[n2c.decode(node.query([0, [2, [1]]]))]
        point = n2c.decode(node.query([3]))
        number = n2c.decode(node.query([2]))
        state = node.current_cbor(era, n2c.CHAIN_DEP_STATE)
        wrapped = node.current_cbor(era, [9, n2c.CHAIN_DEP_STATE])
    out.write_text(json.dumps({
        "network": network, "release": release, "version": version, "era": era,
        "slot": point[0] if point else None,
        "hash": point[1].hex() if point and not patched else None,
        "block": number[1] if len(number) > 1 else None,
        "state": state.hex(), "cbor": wrapped.hex()}, indent=1) + "\n")


def second_node(out, prepare, patched=False):
    """Captures a second node with the configuration of the run and the database that
    `prepare` fills."""
    binary = Path(os.environ["REFERENCE_CLI"]).parent / "cardano-node"
    run = Path(tempfile.mkdtemp(prefix="second."))
    socket = run / "node.socket"
    # The run's topology names no peer, in the form of its networking stack.
    topology = Path(os.environ["REFERENCE_SOCKET"]).parent / "topology.json"
    (run / "db").mkdir()
    prepare(run / "db")
    log = open(run / "node.log", "wb")
    node = subprocess.Popen(
        [binary, "run", "--config", os.environ["REFERENCE_CONFIG"], "--topology",
         topology, "--database-path", run / "db", "--socket-path", socket,
         "--host-addr", "127.0.0.1", "--port", "3002"], stdout=log, stderr=log)
    try:
        for _ in range(600):
            try:
                capture(out, socket, patched)
                return
            except OSError:
                if node.poll() is not None:
                    break
                time.sleep(0.1)
        raise SystemExit((run / "node.log").read_text()[-4000:])
    finally:
        node.terminate()
        node.wait()
        shutil.rmtree(run)


def patched(snapshot, counters, out):
    capture(out, os.environ["REFERENCE_SOCKET"])
    state = bytes.fromhex(json.loads(out.read_text())["state"])
    item = n2c.decode(state)
    if n2c.encode(item) != state:
        raise SystemExit("the captured state is not in the encoder's form")
    version, body = item
    holder, at = (body[1][0], 0) if version == 1 else (body, 1)
    extra = {bytes([n]) * 28: 10 * n for n in range(1, counters - len(holder[at]) + 1)}
    holder[at] = dict(sorted({**holder[at], **extra}.items()))
    replacement = n2c.encode(item)

    def prepare(database):
        shutil.copytree(os.environ["REFERENCE_IMMUTABLE"], database / "immutable")
        (database / "protocolMagicId").write_text(os.environ["REFERENCE_MAGIC"])
        target = database / "ledger" / snapshot.name
        target.parent.mkdir()
        if snapshot.is_dir():
            shutil.copytree(snapshot, target)
            file = target / "state"
        else:
            shutil.copyfile(snapshot, target)
            file = target
        data = file.read_bytes()
        if data.count(state) != 1:
            raise SystemExit(f"the snapshot holds the chain state {data.count(state)} times")
        file.write_bytes(data.replace(state, replacement))
        if snapshot.is_dir():
            # `crcOfConcat`: the CRC-32 of the decimal CRCs of the state and the tables.
            meta = json.loads((target / "meta").read_text())
            tables = "tables/tvar" if (target / "tables").is_dir() else "tables"
            crcs = [zlib.crc32((target / name).read_bytes()) for name in ("state", tables)]
            meta["checksum"] = zlib.crc32("".join(map(str, crcs)).encode())
            (target / "meta").write_text(json.dumps(meta, separators=(",", ":")))

    second_node(out, prepare, patched=True)
    result = n2c.decode(bytes.fromhex(json.loads(out.read_text())["state"]))
    found = result[1][1][0][0] if result[0] == 1 else result[1][1]
    if len(found) != counters:
        raise SystemExit(f"the node did not load the patched state: {len(found)} counters")


if __name__ == "__main__":
    if sys.argv[1:2] == ["--prefix"]:
        source, target = Path(sys.argv[2]).expanduser(), Path(sys.argv[3])
        prefix(source, target, int(sys.argv[4]), int(sys.argv[5]))
    elif sys.argv[1:2] == ["--origin"]:
        second_node(Path(sys.argv[2]), lambda database: None)
    elif sys.argv[1:2] == ["--patched"]:
        patched(Path(sys.argv[2]), int(sys.argv[3]), Path(sys.argv[4]))
    else:
        capture(Path(sys.argv[1]), os.environ["REFERENCE_SOCKET"])
