#!/usr/bin/env python3
"""Run inside the reference lab: the bytes of the ratification queries 24, 26, 30, 32 and 33 of the
stock node at its tip, whole and filtered, one file per query in the folder of the argument.

    python3 tools/reference/reference.py --network vector-testnet ... -- \\
        python3 fixtures/ratifyanswers/capture.py OUT [VERSION]

VERSION is the node-to-client version, 19 by default (cardano-node 11.2.4 offers only 23). Run it
from the repository root, where tools/state holds the node-to-client client."""
import os
import sys
from pathlib import Path

sys.path.insert(0, "tools/state")
import n2c  # noqa: E402


def queries(client):
    """The queries, the filtered ones with members that the whole answers have and one unknown."""
    dreps = client.current("Conway", [26, frozenset()])
    pools = client.current("Conway", [30, frozenset()])
    # A DRep key is a list, which the decoder reads as a tuple.
    some_dreps = sorted(dreps)[:2] + [(0, bytes(28)), (2,)]
    some_pools = sorted(pools)[:2] + [bytes(28)]
    return {
        "24": [24],
        "26all": [26, frozenset()],
        "26some": [26, frozenset(some_dreps)],
        "30all": [30, frozenset()],
        "30some": [30, frozenset(some_pools)],
        "32": [32],
        "33": [33],
    }


def main():
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    version = int(sys.argv[2]) if len(sys.argv) > 2 else 19
    socket_path, magic = os.environ["REFERENCE_SOCKET"], int(os.environ["REFERENCE_MAGIC"])
    with n2c.Client(socket_path, magic, timeout=900, version=version) as client:
        epoch = client.current("Conway", [1])
        (out / "tip").write_text(
            f"{os.environ['REFERENCE_TIP_SLOT']} {os.environ['REFERENCE_TIP_HASH']} epoch {epoch} version {version}\n")
        for name, request in queries(client).items():
            (out / f"{name}.query").write_bytes(n2c.encode(request))
            answer = client.current_cbor("Conway", request)
            (out / f"{name}.cbor").write_bytes(answer)
            print(f"{name}: {len(answer)} bytes, {answer[:40].hex()}", flush=True)


if __name__ == "__main__":
    main()
