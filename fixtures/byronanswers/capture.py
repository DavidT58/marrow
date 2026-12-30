#!/usr/bin/env python3
"""Captures GetUpdateInterfaceState of the stock node for the pkg/byronanswers tests.

    reference.py --network NAME [--source DIR] --chunks N -- \\
        python3 capture.py OUT.json [--all] [--tail N] [--match BLOCKS]
        [--boundaries] [--origin] [--probe] [--write BLOCKS]

It runs as the COMMAND of tools/reference/reference.py on a prefix whose tip is in Byron. For
a Vector prefix that ends inside an epoch, give as --source a folder that
`fixtures/chainanswers/capture.py --prefix SOURCE DEST CHUNKS BLOCKS` wrote.

The reference node holds the prefix as immutable blocks, so it keeps only its tip. This script
starts a second stock node with an empty database that syncs from it: that one keeps the last
k blocks (2160) and can acquire each of them, and the origin when the prefix is shorter.

The fixtures come from these runs. cardano-preprod.json and .blocks: --chunks 4 with --all
--origin --probe --write. cardano-mainnet.json: the default chunks with --tail 2 --probe.
vector-mainnet.json: the points of runs on prefixes cut at blocks 1500 (with --origin), 6000,
14200, 51000, 54400 and 57000, and on --chunks 4, each with --match
fixtures/byronupdate/vector-mainnet-updates.blocks --boundaries --tail 1.

It captures the result bytes of the Byron query, without the era wrapper of QueryIfCurrent, at
the blocks of the prefix that the node can still acquire: all of them (--all), the last N
(--tail N), those of the file BLOCKS (--match; stored blocks, one after the other), or each
boundary block with its neighbours (--boundaries). --origin adds the origin. --probe records how
the node answers other forms of a Byron query. --write copies the Byron blocks of the prefix,
one after the other, to BLOCKS.
"""

import argparse
import contextlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "tools/state"), str(ROOT / "tools/reference")]
import n2c  # noqa: E402
import reference  # noqa: E402

RELEASES = {"vector-mainnet": "10.5.3", "vector-testnet": "10.5.3",
            "cardano-mainnet": "11.2.4", "cardano-preprod": "11.2.4"}
# GetUpdateInterfaceState: the integer 0 as the query of era 0 (Byron), in QueryIfCurrent.
QUERY = bytes.fromhex("82008200820000")
# Other forms of a Byron query: an unknown tag, a list, and 0 in a longer encoding.
PROBES = {
    "tag_1": "82008200820001",
    "list": "8200820082008100",
    "wide_zero": "8200820082001800",
}


def chain(immutable):
    """(boundary, number, slot, hash, block) of the Byron blocks of the prefix, in order."""
    number = 0
    chunk = 0
    while (immutable / f"{chunk:05}.secondary").is_file():
        for (slot, header_hash), block in reference.chunk_blocks(immutable, chunk):
            kind = block[1]  # [era, block]
            if kind > 1:
                return
            number += kind  # a boundary block repeats the number of the block before it
            yield kind == 0, number, slot, header_hash, block
        chunk += 1


def stored(path):
    """The blocks that the file at `path` concatenates."""
    data = Path(path).read_bytes()
    blocks = set()
    while data:
        end = n2c.Scanner().end(data)
        blocks.add(data[:end])
        data = data[end:]
    return blocks


def send(node, payload):
    """A state query message of raw bytes; the reply, or None when the node closes."""
    node.socket.sendall(struct.pack(">IHH", 0, n2c.STATE_QUERY, len(payload)) + payload)
    try:
        return node.receive(n2c.STATE_QUERY)
    except (n2c.Bad, ConnectionError):
        return None


def result(node, query):
    """The result of a Byron query on the acquired state."""
    reply = send(node, b"\x82\x03" + query)
    if reply is None or reply[:3] != b"\x82\x04\x81":
        raise SystemExit(f"unexpected reply {reply and reply[:64].hex()}")
    return reply[3:]


def acquire(node, point, held):
    """Acquires `point`, [] or [slot, hash], on a session that holds a state or not; False
    when the node does not have it."""
    node.send(n2c.STATE_QUERY, [6 if held else 0, point])
    reply = n2c.decode(node.receive(n2c.STATE_QUERY))
    if reply == [1]:
        return True
    if reply[0] != 2:
        raise SystemExit(f"unexpected acquire reply {reply}")
    return False


@contextlib.contextmanager
def follower(network, version, magic):
    """The socket of a second stock node that synced the whole prefix from the first one."""
    binary = Path(os.environ["REFERENCE_CLI"]).parent / "cardano-node"
    run = Path(tempfile.mkdtemp(prefix="follower."))
    port = int(os.environ["REFERENCE_PORT"])
    if network.startswith("vector-"):
        topology = {"Producers": [{"addr": "127.0.0.1", "port": port, "valency": 1}]}
    else:
        root = {"accessPoints": [{"address": "127.0.0.1", "port": port}], "advertise": False,
                "trustable": True, "hotValency": 1, "warmValency": 1}
        topology = {"localRoots": [root], "publicRoots": [], "bootstrapPeers": None,
                    "useLedgerAfterSlot": -1}
    (run / "topology.json").write_text(json.dumps(topology))
    (run / "db").mkdir()
    # A copy of the configuration with its genesis files. Genesis mode (node 11 configurations)
    # disconnects a peer whose old tip says AwaitReply, so the follower runs in Praos mode.
    shutil.copytree(Path(os.environ["REFERENCE_CONFIG"]).parent, run / "config")
    config = run / "config" / Path(os.environ["REFERENCE_CONFIG"]).name
    text = config.read_text()
    if text.lstrip().startswith("{"):
        settings = json.loads(text)
        settings["Configuration"]["Consensus"] = {"ConsensusMode": "PraosMode"}
        config.write_text(json.dumps(settings))
    path = run / "node.socket"
    log = open(run / "node.log", "wb")
    node = subprocess.Popen(
        [binary, "run", "--config", config, "--topology",
         run / "topology.json", "--database-path", run / "db", "--socket-path", path,
         "--host-addr", "127.0.0.1", "--port", str(port + 1)], stdout=log, stderr=log)
    tip = [int(os.environ["REFERENCE_TIP_SLOT"]),
           bytes.fromhex(os.environ["REFERENCE_TIP_HASH"])]
    try:
        deadline = time.monotonic() + 600
        while True:
            try:
                with n2c.Client(path, magic, timeout=10, version=version) as client:
                    if n2c.decode(client.query([3])) == tip:
                        break
            except (OSError, n2c.Bad):
                pass
            if node.poll() is not None or time.monotonic() > deadline:
                raise SystemExit("the follower did not sync:\n" + (run / "node.log").read_text()[-4000:])
            time.sleep(0.2)
        yield path
    finally:
        node.terminate()
        node.wait()
        shutil.rmtree(run)


def capture(args):
    network = os.environ["REFERENCE_PROFILE"]
    release = RELEASES[network]
    # Node 11.2.4 serves only version 23; 10.x serves 16.
    version = 23 if release.startswith("11.") else 16
    magic = int(os.environ["REFERENCE_MAGIC"])
    with follower(network, version, magic) as socket:
        record(args, network, release, version, magic, socket)


def record(args, network, release, version, magic, socket):
    blocks = list(chain(Path(os.environ["REFERENCE_IMMUTABLE"])))
    wanted = stored(args.match) if args.match else set()
    points = []
    origin = None
    with n2c.Client(socket, magic, timeout=600, version=version) as node:
        held = True
        for index, (boundary, number, slot, header_hash, block) in enumerate(blocks):
            near = args.boundaries and any(b[0] for b in blocks[max(index - 1, 0):index + 2])
            if not (args.all or near or block in wanted or index >= len(blocks) - args.tail):
                continue
            held = acquire(node, [slot, header_hash], held)
            if not held:
                continue
            if n2c.decode(node.query([3])) != [slot, header_hash]:
                raise SystemExit(f"the node acquired another point than block {number}")
            points.append({"number": number, "boundary": boundary, "slot": slot,
                           "hash": header_hash.hex(), "state": result(node, QUERY).hex()})
        if args.origin:
            if not acquire(node, [], held):
                raise SystemExit("the node does not have the origin")
            origin = result(node, QUERY).hex()
    probes = {}
    if args.probe:
        for name, query in PROBES.items():
            with n2c.Client(socket, magic, timeout=600, version=version) as node:
                reply = send(node, b"\x82\x03" + bytes.fromhex(query))
                probes[name] = "closed" if reply is None else reply.hex()
    args.out.write_text(json.dumps({
        "network": network, "release": release, "version": version,
        "points": points, "origin": origin, "probes": probes}, indent=1) + "\n")
    if args.write:
        Path(args.write).write_bytes(b"".join(block for *_, block in blocks))
    print(f"{network}: {len(points)} points, tip block {blocks[-1][1]}", file=sys.stderr)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("out", type=Path)
    parser.add_argument("--all", action="store_true")
    parser.add_argument("--tail", type=int, default=0)
    parser.add_argument("--match")
    parser.add_argument("--boundaries", action="store_true")
    parser.add_argument("--origin", action="store_true")
    parser.add_argument("--probe", action="store_true")
    parser.add_argument("--write")
    capture(parser.parse_args())
