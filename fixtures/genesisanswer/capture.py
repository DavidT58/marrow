#!/usr/bin/env python3
"""Record what a stock node answers to GetGenesisConfig (era query 11). Run it under the lab,
from the repository root:

    python3 tools/reference/reference.py --network NAME [--source DIR] --chunks N --timeout 1200 -- \
        python3 fixtures/genesisanswer/capture.py OUTPUT.json

It asks in the era of the node's tip over every node-to-client version from 16 to 23 that the node
offers. It records each distinct result once, with its versions.

The tests read the Shelley genesis files next to this script: the files that
fixtures/profiles/manifest.json pins, public files of the named repositories.
"""
import hashlib
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "state"))
import n2c  # noqa: E402

GET_GENESIS_CONFIG = [11]


def main(output):
    ready = json.loads(Path(os.environ["REFERENCE_READY"]).read_text())
    manifest = json.loads((ROOT / "fixtures/profiles/manifest.json").read_text())
    profile = next(p for p in manifest["profiles"] if p["name"] == ready["profile"])
    pin = profile["genesis"]["shelley"]
    shelley = Path(os.environ["REFERENCE_CONFIG"]).parent / pin["path"]
    if hashlib.sha256(shelley.read_bytes()).hexdigest() != pin["sha256"]:
        sys.exit("the node has another Shelley genesis than the pinned one")
    era = ready["tip"]["era"]
    results = {}
    for version in range(16, 24):
        try:
            with n2c.Client(os.environ["REFERENCE_SOCKET"], int(os.environ["REFERENCE_MAGIC"]),
                            timeout=120, version=version) as client:
                results.setdefault(client.current_cbor(era, GET_GENESIS_CONFIG).hex(), []).append(version)
        except n2c.Bad as error:
            if "refused node-to-client" not in str(error):
                raise
    record = {
        "node": ready["node"],
        "profile": ready["profile"],
        "era": era,
        "tip_slot": ready["tip"]["slot"],
        "answers": [{"versions": versions, "result": result} for result, versions in results.items()],
    }
    Path(output).write_text(json.dumps(record, indent=1) + "\n")
    for answer in record["answers"]:
        print(f"{ready['node']} {ready['profile']} {era}: versions {answer['versions']}, "
              f"{len(answer['result']) // 2} bytes")


if __name__ == "__main__":
    main(sys.argv[1])
