#!/usr/bin/env python3
"""Record what a stock cardano-node answers over LocalTxSubmission to transactions of its own chain,
submitted again on a private, loopback-only copy of it: their inputs are spent and most of their
validity intervals have ended, so it refuses each with the `ApplyTxError` of the era of its tip.
Nothing is signed or changed: each transaction is made of the bytes of its block. Run it as the
COMMAND of the reference lab, from the repository root:

    python3 tools/reference/reference.py --network NAME --source DIR --chunks N -- \\
        python3 fixtures/earlyreply/capture.py [OUT.json TXID...]

Without arguments it lists the transactions of the chain with what their bodies and witnesses hold,
to choose from. With them it submits each TXID and writes OUT.json: the node release, the tip, and
for each transaction the slot and era of its block, its bytes, the outputs of its inputs and
collateral that the UTxO set still holds and the `error` of MsgRejectTx, the reason
`[[era, ApplyTxError]]`.

Use `tests/relay.py BINARY --spent` with the same profile, release and chunk count to compare
the recorded errors with Marrow. This check sends only original, confirmed transactions to
the local Marrow socket, never to the reference node.
"""
import hashlib
import importlib.util
import json
import os
import socket
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools/state"))


def load(name, path):
    """A module by its file: this script and fixtures/rejecttx/capture.py share a name."""
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


rt = load("rejecttx_capture", ROOT / "fixtures/rejecttx/capture.py")
n2c = load("state_n2c", ROOT / "tools/state/n2c.py")

reference = rt.reference  # tools/reference/reference.py, which rejecttx/capture.py imports

# The version that the state queries offer to each pinned release.
QUERY_VERSIONS = {"10.1.4": 16, "10.4.1": 20, "10.5.3": 20, "11.2.4": 23}
ERAS = {2: "Shelley", 3: "Allegra", 4: "Mary", 5: "Alonzo", 6: "Babbage", 7: "Conway"}
BODY_KEYS = {3: "ttl", 4: "certificates", 5: "withdrawals", 6: "update", 8: "start", 9: "mint",
             11: "integrity", 13: "collateral", 14: "signers", 15: "network"}
WITNESS_KEYS = {1: "native", 2: "bootstrap", 3: "plutus", 4: "datums", 5: "redeemers"}


def pairs(item):
    """The raw keys and values of a map by its integer keys."""
    entries = rt.items(item)
    return {rt.number(entries[i]): entries[i + 1] for i in range(0, len(entries), 2)}


def transactions(immutable, slots=None):
    """(txid, block era, slot, transaction bytes) of each transaction from Shelley on."""
    chunks = (sorted({slot // reference.CHUNK_SLOTS for slot in slots}) if slots is not None
              else sorted(int(p.stem) for p in immutable.glob("*.chunk")))
    for chunk in chunks:
        for (slot, _), block in reference.chunk_blocks(immutable, chunk):
            if slots is not None and slot not in slots:
                continue
            era, content = rt.items(block)
            era = rt.number(era)
            if era < 2:
                continue
            parts = rt.items(content)  # header, bodies, witnesses, metadata, invalid ones
            auxiliary = pairs(parts[3])
            invalid = {rt.number(x) for x in rt.items(parts[4])} if era >= 5 else set()
            for i, (body, witnesses) in enumerate(zip(rt.items(parts[1]), rt.items(parts[2]))):
                fields = [body, witnesses]
                if era >= 5:
                    fields.append(b"\xf4" if i in invalid else b"\xf5")
                fields.append(auxiliary.get(i, b"\xf6"))
                txid = hashlib.blake2b(body, digest_size=32).hexdigest()
                yield txid, era, slot, rt.head(4, len(fields)) + b"".join(fields)


def features(tx):
    body, witnesses = rt.items(tx)[:2]
    body, witnesses = pairs(body), pairs(witnesses)
    held = [name for key, name in BODY_KEYS.items() if key in body]
    held += [name for key, name in WITNESS_KEYS.items() if key in witnesses]
    if any(rt.items(output)[1][0] >> 5 == 4 for output in rt.items(body[1])):
        held.append("assets")
    return held


def spent_from(tx):
    """The inputs and collateral inputs of a transaction, as [txid, index] pairs."""
    body = pairs(rt.items(tx)[0])
    found = []
    for key in (0, 13):
        if key in body:
            members = body[key]
            if members[0] >> 5 == 6:  # a set tag
                members = members[3:]
            for member in rt.items(members):
                txid, index = rt.items(member)
                found.append([txid[2:], rt.number(index)])
    return found


def capture(out, wanted):
    release = os.environ["REFERENCE_NODE_RELEASE"]
    ready = json.loads(Path(os.environ["REFERENCE_READY"]).read_text())
    chain = {txid: (era, slot, tx) for txid, era, slot, tx in
             transactions(Path(os.environ["REFERENCE_IMMUTABLE"])) if txid in wanted}
    missing = [txid for txid in wanted if txid not in chain]
    if missing:
        raise SystemExit(f"not on this chain: {missing}")
    tip_era = ready["tip"]["era"]
    path, magic = os.environ["REFERENCE_SOCKET"], int(os.environ["REFERENCE_MAGIC"])
    node = rt.Node(path, magic)
    cases = []
    with n2c.Client(path, magic, version=QUERY_VERSIONS[release]) as state:
        for txid in wanted:
            era, slot, tx = chain[txid]
            # GetUTxOByTxIn: which of the inputs the tip still holds.
            held = state.current_cbor(tip_era, [15, spent_from(tx)])
            # The HardFork era index of a block era tag.
            node.send(6, [0, [era - 1, rt.Tag(24, tx)]])
            reply = node.receive(6)
            if reply == b"\x81\x01":
                raise SystemExit(f"the node accepted {txid}")
            if reply[:2] != b"\x82\x02":
                raise SystemExit(f"LocalTxSubmission answered {reply[:64].hex()}")
            cases.append({"txid": txid, "era": ERAS[era], "slot": slot, "tx": tx.hex(),
                          "utxo": held.hex(), "error": reply[2:].hex()})
    record = {"schema": "marrow-earlyreply/1", "network": ready["profile"], "node": release,
              "tip": {key: ready["tip"][key] for key in ("slot", "block", "era")},
              "cases": cases}
    Path(out).write_text(json.dumps(record, indent=1) + "\n")


def compare(path):
    """Check stored replies only at the recorded block, with the bytes of that chain."""
    ready = json.loads(Path(os.environ["REFERENCE_READY"]).read_text())
    if ready["host"] != "127.0.0.1" or {n for _, n in socket.if_nameindex()} != {"lo"}:
        raise SystemExit("use a loopback-only reference lab")
    if Path(path).samefile(os.environ["REFERENCE_SOCKET"]):
        raise SystemExit("the target must not be the reference socket")
    name = f'{ready["profile"]}-{ready["chunks"]}'
    fixture = json.loads(Path(__file__).with_name(name + ".json").read_bytes())
    if (fixture["schema"] != "marrow-earlyreply/1" or fixture["network"] != ready["profile"]
            or ready["node"] != "cardano-node " + fixture["node"] or not fixture["cases"]
            or fixture["tip"] != {k: ready["tip"][k] for k in ("slot", "block", "era")}):
        raise SystemExit("the stored replies do not describe this reference")
    slots = {case["slot"] for case in fixture["cases"]}
    chain = {key: (era, slot, tx) for key, era, slot, tx in
             transactions(Path(os.environ["REFERENCE_IMMUTABLE"]), slots)}
    differences = 0
    for case in fixture["cases"]:
        key = case["txid"]
        era, slot, tx = chain[key]
        if (ERAS[era], slot, tx.hex()) != (case["era"], case["slot"], case["tx"]):
            raise SystemExit(f"transaction differs from its block: {key}")
        node = rt.Node(path, ready["magic"])
        try:
            node.send(6, [0, [era - 1, rt.Tag(24, tx)]])
            actual = node.receive(6).hex()
        except rt.Closed:
            actual = "closed"
        finally:
            node.socket.close()
        expected = "8202" + case["error"]
        if actual != expected:
            print(f"{name}: {key}: got {actual}, expected {expected}", flush=True)
            differences += 1
    print(f'{name}: {len(fixture["cases"])} historical submissions, {differences} different', flush=True)
    if differences:
        raise SystemExit(1)


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "--compare":
        compare(sys.argv[2])
        return
    if not sys.argv[1:]:
        for txid, era, slot, tx in transactions(Path(os.environ["REFERENCE_IMMUTABLE"])):
            print(txid, ERAS[era], slot, len(tx), ",".join(features(tx)))
        return
    if not sys.argv[2:]:
        raise SystemExit(__doc__)
    capture(sys.argv[1], sys.argv[2:])


if __name__ == "__main__":
    main()
