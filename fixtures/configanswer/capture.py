#!/usr/bin/env python3
"""Record what a stock node does with DebugLedgerConfig, the top-level query [4] of
LocalStateQuery. Run it under the lab, from the repository root:

    python3 tools/reference/reference.py --network NAME [--source DIR] --chunks N \
        [--node dingo] -- python3 fixtures/configanswer/capture.py OUTPUT.json

For each node-to-client version from 16 to 23 that the node offers, it acquires the volatile
tip and asks. It records whether the node answers or closes the connection, the length and the
BLAKE2b-256 of the result, and the result itself unless it is longer than 64 KiB. A result of
cardano-node 10 is not one CBOR item, so the reader takes what arrives until the node is silent.

The lab serves Dingo on the Vector networks only. The Dingo captures of the other networks ran
with a private copy of reference.py that also allowed them in DINGO_NETWORKS, passed Dingo's
network name `preprod` or `mainnet` for Cardano and, because cardano-cli 11 has no `ping`,
skipped the lab's node-to-node tip comparison with cardano-cli.

The `prime-*-11.2.4` captures ran with a private copy of reference.py that named node 11.2.4
for the Prime networks and gave it an empty P2P topology. Node 11.2.4 reads their launch files; it
refuses the Vector ones, whose Conway genesis has no PlutusV3 cost model of 251 values.
"""
import hashlib
import json
import os
import socket
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "state"))
import n2c  # noqa: E402

LEDGER_CONFIG = [4]
QUIET_SECONDS = 5
LONGEST_RECORDED = 64 * 1024


def ask(path, magic, version):
    """(how the answer ends, the bytes of MsgResult) of one version; None if not offered."""
    try:
        client = n2c.Client(path, magic, timeout=60, version=version)
    except n2c.Bad as error:
        if "refused node-to-client" in str(error):
            return None
        raise
    with client:
        client.send(n2c.STATE_QUERY, [3, LEDGER_CONFIG])
        client.socket.settimeout(QUIET_SECONDS)
        data = bytearray()
        while True:
            try:
                _, protocol, size = struct.unpack(">IHH", client.exactly(8))
                if protocol != 0x8000 | n2c.STATE_QUERY:
                    raise n2c.Bad(f"mux segment of protocol {protocol:#x}")
                data += client.exactly(size)
            except socket.timeout:
                return "open", bytes(data)
            except n2c.Bad as error:
                if "closed" not in str(error):
                    raise
                return "closed", bytes(data)


def complete(data):
    """Whether `data` is one whole CBOR item."""
    return n2c.Scanner().end(data) == len(data)


def main(output):
    ready = json.loads(Path(os.environ["REFERENCE_READY"]).read_text())
    path, magic = os.environ["REFERENCE_SOCKET"], int(os.environ["REFERENCE_MAGIC"])
    answers = []
    for version in range(16, 24):
        answer = ask(path, magic, version)
        if answer is None:
            continue
        end, data = answer
        if data and data[:2] != b"\x82\x04":
            raise n2c.Bad(f"not MsgResult: {data[:64].hex()}")
        result = data[2:]
        record = {"end": end, "bytes": len(result),
                  "one_item": bool(result) and complete(result),
                  "blake2b": hashlib.blake2b(result, digest_size=32).hexdigest(),
                  "result": result.hex() if len(result) <= LONGEST_RECORDED else ""}
        if answers and {k: v for k, v in answers[-1].items() if k != "versions"} == record:
            answers[-1]["versions"].append(version)
        else:
            answers.append({"versions": [version], **record})
        print(f"{ready['node']} {ready['profile']} version {version}: {end}, "
              f"{len(result)} bytes, one item {record['one_item']}", flush=True)
    record = {"node": ready["node"], "profile": ready["profile"],
              "tip_slot": ready["tip"]["slot"], "answers": answers}
    Path(output).write_text(json.dumps(record, indent=1) + "\n")


if __name__ == "__main__":
    main(sys.argv[1])
