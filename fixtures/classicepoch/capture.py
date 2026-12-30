#!/usr/bin/env python3
"""Store the DebugEpochState, DebugNewEpochState and GetGovState answers of the stock node.

    python3 tools/reference/reference.py --network NAME --source DIR --chunks N -- \\
        python3 fixtures/classicepoch/capture.py OUT

Writes OUT/epoch-state.cbor, OUT/new-epoch-state.cbor and OUT/gov-state.cbor, the result item of
each query as the node sends it, and OUT/tip.json: the era, the node-to-client version and the
reference tip.

    python3 tools/reference/reference.py ... -- python3 fixtures/classicepoch/capture.py versions OUT

Writes OUT/versions.txt, one line "QUERY VERSION OUTCOME" for each query and each node-to-client
version from 9 to the highest of the release: "same" when the node answers with the bytes that it
sends at the highest version, "different" when it answers with other bytes, "refused" when it
refuses the version or closes the connection.

    python3 fixtures/classicepoch/capture.py prefix IMMUTABLE CHUNKS BLOCKS TARGET

Writes to TARGET an ImmutableDB of the first CHUNKS chunks of IMMUTABLE whose last chunk holds only
its first BLOCKS blocks, so that the node can be asked between two chunk boundaries. The whole
chunks are symbolic links to IMMUTABLE.
"""
import json
import os
import socket
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools/state"))
import n2c  # noqa: E402

# The highest local version that the reference release of each network offers.
VERSIONS = {"vector-mainnet": 20, "vector-testnet": 20, "prime-mainnet": 18, "prime-testnet": 18}
OLDEST = 9
QUERIES = {"epoch-state": [8], "new-epoch-state": [12], "gov-state": [24]}
ENTRY = 56  # bytes of one secondary index entry


class Client(n2c.Client):
    """n2c.Client offers only versions 16 to 23. This one also offers older ones, whose version
    data before 15 is the network magic alone."""

    def __init__(self, path, magic, version, timeout=600):
        self.socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.socket.settimeout(timeout)
        self.socket.connect(str(path))
        self.received = {n2c.HANDSHAKE: bytearray(), n2c.STATE_QUERY: bytearray()}
        offered = version | 0x8000
        self.send(n2c.HANDSHAKE, [0, {offered: magic if version < 15 else [magic, False]}])
        reply = n2c.decode(self.receive(n2c.HANDSHAKE))
        if reply[:2] != [1, offered]:
            raise n2c.Bad(f"the node refused node-to-client {version}: {reply}")
        self.send(n2c.STATE_QUERY, [8])  # MsgAcquire of the volatile tip
        if (reply := n2c.decode(self.receive(n2c.STATE_QUERY))) != [1]:
            raise n2c.Bad(f"LocalStateQuery did not acquire the tip: {reply}")


def connect(version):
    return Client(os.environ["REFERENCE_SOCKET"], int(os.environ["REFERENCE_MAGIC"]), version)


def current_era(client):
    return n2c.ERAS[n2c.decode(client.query([0, [2, [1]]]))]


def answer(version, query):
    """The result of the block query `query` of the current era, asked at `version`."""
    with connect(version) as client:
        return client.query([0, [0, [n2c.ERAS.index(current_era(client)), query]]])


def capture(out):
    out.mkdir(parents=True, exist_ok=True)
    profile = os.environ["REFERENCE_PROFILE"]
    version = VERSIONS[profile]
    with connect(version) as client:
        era = current_era(client)
        for name, query in QUERIES.items():
            result = client.query([0, [0, [n2c.ERAS.index(era), query]]])
            (out / f"{name}.cbor").write_bytes(result)
            print(f"{name}: {len(result)} bytes", flush=True)
    tip = {"network": profile, "era": era, "version": version,
           "slot": int(os.environ["REFERENCE_TIP_SLOT"]), "hash": os.environ["REFERENCE_TIP_HASH"],
           "block": int(os.environ["REFERENCE_TIP_BLOCK"])}
    (out / "tip.json").write_text(json.dumps(tip, sort_keys=True) + "\n")


def versions(out):
    out.mkdir(parents=True, exist_ok=True)
    highest = VERSIONS[os.environ["REFERENCE_PROFILE"]]
    lines = []
    for name, query in QUERIES.items():
        newest = answer(highest, query)
        for version in range(OLDEST, highest + 1):
            try:
                outcome = "same" if answer(version, query) == newest else "different"
            except (n2c.Bad, OSError) as error:
                outcome = "refused"
                print(f"{name} at {version}: {error}", flush=True)
            lines.append(f"{name} {version} {outcome}\n")
    (out / "versions.txt").write_text("".join(lines))
    print("".join(lines), end="", flush=True)


def prefix(source, chunks, blocks, target):
    target.mkdir(parents=True)
    for number in range(chunks - 1):
        for suffix in ("chunk", "primary", "secondary"):
            name = f"{number:05}.{suffix}"
            os.symlink((source / name).resolve(), target / name)
    name = f"{chunks - 1:05}"
    secondary = (source / f"{name}.secondary").read_bytes()
    total = len(secondary) // ENTRY
    if not 0 < blocks < total:
        sys.exit(f"chunk {name} holds {total} blocks")
    end = int.from_bytes(secondary[blocks * ENTRY:blocks * ENTRY + 8], "big")
    (target / f"{name}.secondary").write_bytes(secondary[:blocks * ENTRY])
    with open(source / f"{name}.chunk", "rb") as stream:
        (target / f"{name}.chunk").write_bytes(stream.read(end))
    # The primary index holds, after its version byte, the secondary offset of each relative slot.
    primary = (source / f"{name}.primary").read_bytes()
    keep = 1
    while int.from_bytes(primary[keep:keep + 4], "big") != blocks * ENTRY:
        keep += 4
    (target / f"{name}.primary").write_bytes(primary[:keep + 4])


def main():
    if sys.argv[1] == "prefix":
        source, chunks, blocks, target = sys.argv[2:]
        prefix(Path(source), int(chunks), int(blocks), Path(target))
    elif sys.argv[1] == "versions":
        versions(Path(sys.argv[2]))
    else:
        capture(Path(sys.argv[1]))


if __name__ == "__main__":
    main()
