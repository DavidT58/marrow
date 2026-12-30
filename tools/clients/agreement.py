#!/usr/bin/env python3
"""Compare two independent local sockets, not two tip heights.

    python3 tools/clients/agreement.py --network NAME --reference STOCK --socket MARROW
        [--timeout SECONDS] [--textfile DIR/check.prom]

Both nodes must keep their complete chain and offer the profile's native local version.
Check an early, independently recorded block on both chains. Then find the earlier
immutable point on the other chain. Only that prefix is known to be stable on both.
The later immutable point is the first possible overlap of the two query windows.
Compare small state queries there, never at two sampled volatile tips.

One JSON result. Exit 0: match, 1: disagreement, 2: not enough shared history yet,
125: the comparison could not run. No transaction, TCP connection or full UTxO read.
"""
import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import tempfile
import time

import matrix

n2c = matrix.n2c
CHAIN_SYNC = 5
EXIT = {"match": 0, "different": 1, "pending": 2, "unavailable": 125}


def immutable(session):
    session.send(n2c.STATE_QUERY, [10])  # MsgAcquire ImmutableTip
    if session.receive(n2c.STATE_QUERY) != b"\x81\x01":
        raise n2c.Bad("cannot acquire the immutable tip")
    point = n2c.decode(session.query([3]))
    if not point:
        return None
    slot, digest = point
    _, number = n2c.decode(session.query([2]))
    return {"slot": slot, "hash": digest.hex(), "block": number}


def wire(point):
    return [point["slot"], bytes.fromhex(point["hash"])]


def includes(session, point):
    """Local ChainSync can intersect before the oldest state the node still keeps."""
    session.send(CHAIN_SYNC, [4, [wire(point)]])
    reply = n2c.decode(session.receive(CHAIN_SYNC))
    if len(reply) == 2 and reply[0] == 6:
        return False
    if len(reply) != 3 or reply[:2] != [5, wire(point)]:
        raise n2c.Bad("unexpected intersection reply")
    return True


def compare(sessions, anchor, report):
    tips = report["immutable"] = {name: immutable(link) for name, link in sessions.items()}
    for name, tip in tips.items():
        if tip is None or tip["slot"] < anchor["slot"]:
            return "pending", f"{name} has not made the profile anchor immutable"
        if not includes(sessions[name], anchor):
            return "different", f"{name} does not hold the profile anchor"

    early, late = sorted(tips, key=lambda name: (tips[name]["slot"], tips[name]["block"]))
    if tips[early] != tips[late]:
        if not includes(sessions[late], tips[early]):
            # A Byron boundary and a regular block can occupy the same slot.
            if tips[early]["slot"] != tips[late]["slot"] or not includes(sessions[early], tips[late]):
                return "different", "the immutable chains diverge"
            early, late = late, early
        report["common_immutable"] = tips[early]
        sessions[early].send(n2c.STATE_QUERY, [6, wire(tips[late])])
        reply = n2c.decode(sessions[early].receive(n2c.STATE_QUERY))
        if reply in ([2, 0], [2, 1]):
            # Too old, not reached yet, or a volatile fork. Do not call this a split.
            return "pending", "no shared acquisition at the later immutable point"
        if reply != [1]:
            raise n2c.Bad(f"unexpected reacquisition reply: {reply}")
    else:
        report["common_immutable"] = tips[early]

    at = report["compared_at"] = tips[late]
    checks = report["checks"] = []
    for link in sessions.values():
        if n2c.decode(link.query([3])) != wire(at):
            return "different", "a held ledger is not at the requested point"
    checks.append("chain point")
    reference, relay = sessions["reference"], sessions["relay"]
    era_query = [0, [2, [1]]]
    era = n2c.decode(reference.query(era_query))
    if era != n2c.decode(relay.query(era_query)):
        return "different", "current era"
    if era not in range(len(n2c.ERAS)):
        raise n2c.Bad(f"unknown era {era}")
    report["era"] = n2c.ERAS[era]
    checks.append("current era")
    requests = {"system start": [1], "block number": [2]}
    if era:
        for name, tag in (("ledger tip", 0), ("epoch", 1), ("protocol parameters", 3), ("chain dependent state", 13)):
            requests[name] = [0, [0, [era, [tag]]]]
    for name, query in requests.items():
        left, right = reference.query(query), relay.query(query)
        if left != right:
            return "different", name
        if query[0] == 0 and left[:1] != b"\x81":
            raise n2c.Bad(f"{name}: the node did not return a result in the acquired era")
        checks.append(name)
    return "match", "both nodes hold the same stable prefix and agree on the sampled state"


def measure(profile, reference, relay, timeout):
    network = profile["name"]
    version = max(matrix.RELEASES[profile["reference"]["node"]].versions)
    points = json.loads((matrix.ROOT / "tools/state/points.json").read_bytes())["points"]
    anchor = min((p for p in points if p["network"] == network), key=lambda p: p["height"])["tip"]
    result = {"network": network, "version": version, "anchor": anchor}
    try:
        if os.path.samefile(reference, relay):
            raise n2c.Bad("supply two distinct node sockets")
        with ExitStack() as stack:
            sessions = {}
            for name, path in (("reference", reference), ("relay", relay)):
                link = stack.enter_context(matrix.connect(path, profile["network_magic"], version, timeout))
                link.received[CHAIN_SYNC] = bytearray()
                sessions[name] = link
            status, reason = compare(sessions, anchor, result)
    except (OSError, n2c.Bad, ValueError) as error:
        status, reason = "unavailable", str(error)
    return dict(result, status=status, reason=reason, checked_at=int(time.time()))


def publish(path, result):
    """Replace the previous sample only after the complete record is on disk."""
    text = (f'marrow_agreement_result{{network="{result["network"]}",status="{result["status"]}"}} 1\n'
            f'marrow_agreement_checked_seconds{{network="{result["network"]}"}} {result["checked_at"]}\n')
    with tempfile.NamedTemporaryFile(dir=path.parent, mode="w", delete=False) as output:
        temp = Path(output.name)
        try:
            output.write(text)
            output.flush()
            os.fchmod(output.fileno(), 0o644)
            temp.replace(path)
        finally:
            temp.unlink(missing_ok=True)


def main():
    profiles = {p["name"]: p for p in json.loads(matrix.reference.MANIFEST.read_bytes())["profiles"]}
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--network", choices=profiles, required=True)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--socket", type=Path, required=True)
    parser.add_argument("--timeout", type=float, default=10, help="seconds per socket operation")
    parser.add_argument("--textfile", type=Path, help="node_exporter textfile collector output, one file per network")
    args = parser.parse_args()
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    if args.textfile and args.textfile.suffix != ".prom":
        parser.error("--textfile must end in .prom")
    result = measure(profiles[args.network], args.reference, args.socket, args.timeout)
    print(json.dumps(result), flush=True)
    if args.textfile:
        publish(args.textfile, result)
    return EXIT[result["status"]]


if __name__ == "__main__":
    raise SystemExit(main())
