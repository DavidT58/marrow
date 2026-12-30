#!/usr/bin/env python3
"""Rebuild the transaction samples of pkg/limits: real Vector mainnet transactions with the
outputs that they spend and reference, and the block of cardano-node issue 4228.

    python3 fixtures/limits/make.py VECTOR_MAINNET_IMMUTABLE_DIR

The ImmutableDB must be closed (no node writes it). The expected size, fee and budget of each
sample come from the reading of the bytes in this script, which is independent of pkg/limits.
Review the diff after a run.
"""
import hashlib
import json
import math
import struct
import sys
import urllib.request
from fractions import Fraction
from pathlib import Path

HERE = Path(__file__).resolve().parent

# cardano-ledger, Apache-2.0: the block whose first transaction a node with the size bug of
# cardano-node issue 4228 accepted (`goldenMinFee` of the Alonzo test suite).
ISSUE_4228 = (
    "https://raw.githubusercontent.com/IntersectMBO/cardano-ledger/"
    "8af7a3a915a28ddfb091948dadc90b5609376a07/eras/alonzo/test-suite/golden/"
    "hex-block-node-issue-4228.cbor"
)

# Vector mainnet: minFeeA, minFeeB, the execution unit prices and the reference script price have
# not changed since the genesis of each era (the public Koios listing, epochs 4 to 490).
PER_BYTE, FIXED = 45, 156_253
PRICE_MEMORY, PRICE_STEPS = Fraction(577, 10_000), Fraction(721, 10_000_000)
REF_PER_BYTE = Fraction(15)


def head(data, at):
    major, info = data[at] >> 5, data[at] & 31
    if info < 24:
        return major, info, at + 1
    if info == 31:
        return major, None, at + 1
    width = 1 << (info - 24)
    return major, int.from_bytes(data[at + 1:at + 1 + width], "big"), at + 1 + width


def skip(data, at):
    b = data[at]
    major, info = b >> 5, b & 31
    if info < 24:
        value, at = info, at + 1
    elif info == 31:
        value, at = None, at + 1
    else:
        width = 1 << (info - 24)
        value, at = int.from_bytes(data[at + 1:at + 1 + width], "big"), at + 1 + width
    if value is None:
        while data[at] != 0xFF:
            at = skip(data, at)
        return at + 1
    if major < 2 or major == 7:
        return at
    if major < 4:
        return at + value
    if major == 6:
        return skip(data, at)
    for _ in range(value if major == 4 else 2 * value):
        at = skip(data, at)
    return at


def seq(data, at):
    """(start, end) of each element of the array, or each key and value of the map, at `at`."""
    major, value, at = head(data, at)
    if major == 6:
        major, value, at = head(data, at)
    out = []
    count = None if value is None else (value * 2 if major == 5 else value)
    while (count is None and data[at] != 0xFF) or (count is not None and len(out) < count):
        end = skip(data, at)
        out.append((at, end))
        at = end
    return out


def uint(data, at):
    return head(data, at)[1]


def fields(data, at):
    items = seq(data, at)
    return {uint(data, items[i][0]): items[i + 1] for i in range(0, len(items), 2)}


def inputs(data, span):
    out = []
    for s, _ in seq(data, span[0]):
        parts = seq(data, s)
        hs, he = parts[0]
        out.append((data[head(data, hs)[2]:he], uint(data, parts[1][0])))
    return out


def blocks_of(chunk):
    data = chunk.read_bytes()
    secondary = chunk.with_suffix(".secondary").read_bytes()
    offsets = [struct.unpack_from(">Q", secondary, i)[0] for i in range(0, len(secondary), 56)]
    for i, start in enumerate(offsets):
        end = offsets[i + 1] if i + 1 < len(offsets) else len(data)
        yield data[start:end]


def transactions(block):
    kind = block[1]
    if block[0] != 0x82 or kind < 2:
        return
    parts = seq(block, 2)
    if block[parts[1][0]] == 0x80:
        return
    bodies = seq(block, parts[1][0])
    wits = seq(block, parts[2][0])
    aux = fields(block, parts[3][0])
    invalid = set()
    if len(parts) > 4:
        invalid = {uint(block, s) for s, _ in seq(block, parts[4][0])}
    for i, (s, e) in enumerate(bodies):
        yield kind, block[s:e], block[wits[i][0]:wits[i][1]], (block[aux[i][0]:aux[i][1]] if i in aux else None), i in invalid


def redeemers(wits):
    f = fields(wits, 0)
    if 5 not in f:
        return []
    s, _ = f[5]
    units = {}
    if wits[s] >> 5 == 5:
        items = seq(wits, s)
        for i in range(0, len(items), 2):
            k = seq(wits, items[i][0])
            v = seq(wits, items[i + 1][0])
            ex = seq(wits, v[1][0])
            units[(uint(wits, k[0][0]), uint(wits, k[1][0]))] = (uint(wits, ex[0][0]), uint(wits, ex[1][0]))
    else:
        for rs, _ in seq(wits, s):
            r = seq(wits, rs)
            ex = seq(wits, r[3][0])
            units[(uint(wits, r[0][0]), uint(wits, r[1][0]))] = (uint(wits, ex[0][0]), uint(wits, ex[1][0]))
    return list(units.values())


def script_bytes(out):
    """Length of the reference script of an output, or 0."""
    if out[0] >> 5 != 5:
        return 0
    f = fields(out, 0)
    if 3 not in f:
        return 0
    at = head(out, f[3][0])[2]  # tag 24
    _, n, at = head(out, at)
    item = out[at:at + n]
    parts = seq(item, 0)
    if uint(item, parts[0][0]) == 0:
        return parts[1][1] - parts[1][0]
    return head(item, parts[1][0])[1]


def has_assets(out):
    value = seq(out, 0)[1] if out[0] >> 5 == 4 else fields(out, 0)[1]
    return out[value[0]] >> 5 == 4


def ref_fee(n):
    acc, price = Fraction(0), REF_PER_BYTE
    while n >= 25_600:
        acc += 25_600 * price
        price *= Fraction(6, 5)
        n -= 25_600
    return math.floor(acc + n * price)


def facts(kind, body, wits, aux, resolved):
    f = fields(body, 0)
    units = redeemers(wits) if kind >= 5 else []
    memory, steps = sum(u[0] for u in units), sum(u[1] for u in units)
    size = 1 + len(body) + len(wits) + (len(aux) if aux is not None else 1)
    used = set(inputs(body, f[0])) | (set(inputs(body, f[18])) if 18 in f else set())
    ref = sum(script_bytes(resolved[k][1]) for k in used) if kind >= 7 else 0
    fee = uint(body, f[2][0])
    least = PER_BYTE * size + FIXED
    if kind >= 5:
        least += math.ceil(memory * PRICE_MEMORY + steps * PRICE_STEPS)
    if kind >= 7:
        least += ref_fee(ref)
    return {
        "size": size, "fee": fee, "min_fee": least, "memory": memory, "steps": steps,
        "ref_script_bytes": ref,
    }


# name: whether a transaction is the sample of this name. The first one in the chain, with all of
# its inputs made by earlier blocks, is taken.
def wanted(kind, f, outs, units, sample):
    # The chain has a few transactions from Shelley to Alonzo, and none of them runs a script.
    return {
        "shelley": kind == 2,
        "allegra": kind == 3,
        "mary": kind == 4,
        "alonzo": kind == 5,
        "babbage-assets": kind == 6 and any(has_assets(o) for o in outs),
        "babbage-collateral-return": kind == 6 and units and 16 in f and 17 in f,
        "conway-publish": kind == 7 and any(script_bytes(o) > 1000 for o in outs),
        "conway-exact-fee": kind == 7 and units and sample["ref_script_bytes"] > 0 and sample["fee"] - sample["min_fee"] < 100,
    }


def samples(directory):
    made, found = {}, {}
    for chunk in sorted(Path(directory).glob("*.chunk")):
        for block in blocks_of(chunk):
            for kind, body, wits, aux, invalid in transactions(block):
                txid = hashlib.blake2b(body, digest_size=32).digest()
                f = fields(body, 0)
                outs = [body[s:e] for s, e in seq(body, f[1][0])]
                keys = inputs(body, f[0])
                for key in (13, 18):
                    if key in f:
                        keys += inputs(body, f[key])
                keys = sorted(set(keys))
                if not invalid and all(k in made for k in keys):
                    resolved = {k: made[k] for k in keys}
                    if sum(len(o) for _, o in resolved.values()) + len(body) + len(wits) < 20_000:
                        sample = facts(kind, body, wits, aux, resolved)
                        units = redeemers(wits) if kind >= 5 else []
                        for name, yes in wanted(kind, f, outs, units, sample).items():
                            if yes and name not in found and txid.hex() not in (s["id"] for s in found.values()):
                                found[name] = {
                                    "name": name, "kind": kind,
                                    "source": f"public Vector mainnet, ImmutableDB chunk {chunk.stem}, tx {txid.hex()[:16]}",
                                    "id": txid.hex(), "body": body.hex(), "witnesses": wits.hex(),
                                    "auxiliary": None if aux is None else aux.hex(),
                                    "inputs": [
                                        {"id": k[0].hex(), "index": k[1], "kind": resolved[k][0], "cbor": resolved[k][1].hex()}
                                        for k in keys
                                    ],
                                    **sample,
                                }
                if not invalid:
                    for index, out in enumerate(outs):
                        made[(txid, index)] = (kind, out)
                elif 16 in f:
                    made[(txid, len(outs))] = (kind, body[f[16][0]:f[16][1]])
    return found


def issue_4228():
    text = urllib.request.urlopen(ISSUE_4228, timeout=60).read().decode().strip()
    block = bytes.fromhex(text)
    parts = seq(block, 0)
    body = seq(block, parts[1][0])[0]
    wits = seq(block, parts[2][0])[0]
    return {
        "source": "cardano-ledger eras/alonzo/test-suite/golden/hex-block-node-issue-4228.cbor, first transaction",
        "body": block[body[0]:body[1]].hex(),
        "witnesses": block[wits[0]:wits[1]].hex(),
    }


def main():
    found = samples(sys.argv[1])
    missing = set(wanted(0, {}, [], [], {"ref_script_bytes": 0, "fee": 0, "min_fee": 0})) - set(found)
    if missing:
        print("no sample for", sorted(missing), file=sys.stderr)
    report = {"issue_4228": issue_4228(), "transactions": sorted(found.values(), key=lambda s: (s["kind"], s["name"]))}
    (HERE / "vectors.json").write_text(json.dumps(report, indent=1) + "\n")
    for s in report["transactions"]:
        print(s["name"], s["size"], s["fee"], s["min_fee"], s["ref_script_bytes"], len(s["inputs"]))


if __name__ == "__main__":
    main()
