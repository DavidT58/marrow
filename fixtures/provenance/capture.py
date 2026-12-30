#!/usr/bin/env python3
"""Run inside the reference lab: the bytes of GetRewardProvenance (tag 14), plain and through
GetCBOR, of the stock node at its tip, with the facts of the reward state at that tip. The point is
appended to the JSON list in OUT.

    python3 tools/reference/reference.py --network NAME [--source DIR] --chunks N -- \\
        python3 fixtures/provenance/capture.py OUT.json

It asks at every node-to-client version from 16 that the node accepts. `reward_pot` is the reward
pot of GetRewardInfoPools (tag 18), that of the last reward calculation: a state with rewards has it
above zero. `tag18_sha256` and `tag18_bytes` identify the whole answer of tag 18. Run it from the
repository root, where tools/state holds the node-to-client client."""
import hashlib
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, "tools/state")
import n2c  # noqa: E402


def rewards(client, era):
    """The reward facts of the tip, from GetEpochNo and GetRewardInfoPools."""
    info = client.current_cbor(era, [18])
    params, pools = n2c.decode(info)
    return {
        "epoch": client.current(era, [1]), "reward_pot": params[2], "total_stake": params[3],
        "pools": len(pools), "tag18_bytes": len(info),
        "tag18_sha256": hashlib.sha256(info).hexdigest(),
    }


def main():
    socket_path, magic = os.environ["REFERENCE_SOCKET"], int(os.environ["REFERENCE_MAGIC"])
    ready = json.loads(Path(os.environ["REFERENCE_READY"]).read_text())
    era = ready["tip"]["era"]
    point = {"node": ready["node"], "network": ready["profile"], "chunks": ready["chunks"],
             "era": era, "slot": ready["tip"]["slot"], "hash": ready["tip"]["hash"]}
    answers = []
    for version in range(16, 24):
        try:
            client = n2c.Client(socket_path, magic, timeout=900, version=version)
        except n2c.Bad as refused:
            print(f"version {version}: {refused}", flush=True)
            continue
        with client:
            if "rewards" not in point:
                point["rewards"] = rewards(client, era)
            answers.append({
                "version": version,
                "tag14": client.current_cbor(era, [14]).hex(),
                "tag14cbor": client.current_cbor(era, [9, [14]]).hex(),
            })
    point["answers"] = answers
    out = Path(sys.argv[1])
    points = json.loads(out.read_text()) if out.exists() else []
    out.write_text("[\n" + ",\n".join(map(json.dumps, points + [point])) + "\n]\n")
    print(json.dumps(point))


if __name__ == "__main__":
    main()
