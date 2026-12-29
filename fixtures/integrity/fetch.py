#!/usr/bin/env python3
"""Rebuild the samples of pkg/integrity and check the script data hash of each with a Python
encoding that is independent of the package. Run from the repository root:

    python3 fixtures/integrity/fetch.py [TESTNET_IMMUTABLE_DIR MAINNET_IMMUTABLE_DIR]

The samples are transactions of the public Vector chains with the outputs that they spend,
reference and create, and the cost models that held for them: those of the Alonzo and Conway
genesis files ($MARROW_CACHE/profiles/<network>/genesis) and, for Plutus V3 on the testnet, the
governance proposal of testnet slot 20723099. Without the directories the stored samples are only
checked. A missing file is written, an existing one must match.
"""
import hashlib
import importlib.util
import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("txseq_fetch", HERE.parent / "txseq" / "fetch.py")
txseq = importlib.util.module_from_spec(spec)
spec.loader.exec_module(txseq)
head, skip, entries, b2b = txseq.head, txseq.skip, txseq.entries, txseq.b2b

# name: (network, chunk, slot, transaction, languages of its redeemers, blocks (chunk, slot) that
# made the outputs it spends and references)
CASES = {
    "babbage-v1-datum-hash": ("testnet", 590, 12746556, 0, [1],
                              [(590, 12746168), (590, 12746380), (590, 12746481)]),
    "babbage-v2-inline-datum": ("testnet", 135, 2921118, 0, [2], [(135, 2919529), (135, 2921094)]),
    "conway-v2-inline-datum": ("testnet", 1010, 21824202, 0, [2], [(1010, 21824136), (1010, 21824170)]),
    "conway-v3-without-datum": ("testnet", 2082, 44982918, 0, [3],
                                [(1087, 23498116), (1087, 23498151), (1087, 23498173),
                                 (1087, 23498204), (1096, 23683228), (1096, 23683255),
                                 (1096, 23683271), (1099, 23742508), (1099, 23757979),
                                 (1112, 24019347), (1112, 24022532), (1115, 24094185),
                                 (1115, 24094301), (1121, 24215579), (1121, 24215619),
                                 (1121, 24215622), (2082, 44982450)]),
    "conway-v3-datum-hash": ("testnet", 982, 21215242, 0, [3], [(982, 21215232)]),
    "babbage-datum-only": ("testnet", 585, 12655311, 0, [], [(585, 12650009)]),
    "conway-datum-only": ("mainnet", 1816, 39240854, 0, [], [(1816, 39236917), (1816, 39238172)]),
}

# The block whose governance action proposes the testnet's Plutus V3 cost model.
PROPOSAL = (959, 20723099)


def mapping(b, at):
    """The value span of each unsigned key of the map at `at`."""
    spans = entries(b, at, 5)[0]
    return {head(b, k)[1]: v for (k, _), v in zip(spans[::2], spans[1::2])}


def array(b, at):
    major, value, after = head(b, at)
    if major == 6:
        assert value == 258
        at = after
    return entries(b, at, 4)[0]


def content(b, at):
    major, length, start = head(b, at)
    assert major in (2, 3) and length is not None
    return b[start:start + length]


def transactions(block):
    """The kind, and each (body span, witness span) and the invalid transactions of a block."""
    _, _, at = head(block, 0)
    _, kind, at = head(block, at)
    start = txseq.segments_at(block)
    bodies, witnesses_at = entries(block, start, 4)
    witnesses, aux_at = entries(block, witnesses_at, 4)
    invalid = []
    if kind >= 5:
        invalid = [head(block, a)[1] for a, _ in entries(block, skip(block, aux_at), 4)[0]]
    return kind, list(zip(bodies, witnesses)), invalid


def outputs_of(block, body):
    """The outputs and, from Babbage on, the collateral return of a body."""
    fields = mapping(block, body[0])
    created = [block[a:z] for a, z in array(block, fields[1][0])]
    returned = block[fields[16][0]:fields[16][1]] if 16 in fields else None
    return created, returned


def refs(block, fields, key):
    """The inputs of field `key` in ledger order."""
    if key not in fields:
        return []
    found = set()
    for a, _ in array(block, fields[key][0]):
        txid, index = entries(block, a, 4)[0]
        found.add((content(block, txid[0]), head(block, index[0])[1]))
    return sorted(found)


def integers(b, at):
    out = []
    for a, _ in array(b, at):
        major, value, _ = head(b, a)
        out.append(value if major == 0 else -1 - value)
    return out


def proposed_v3(block):
    """The V3 cost model of the parameter change that a transaction of `block` proposes."""
    kind, txs, _ = transactions(block)
    for body, _ in txs:
        fields = mapping(block, body[0])
        if 20 not in fields:
            continue
        for p, _ in array(block, fields[20][0]):
            action = array(block, array(block, p)[2][0])
            if head(block, action[0][0])[1] != 0:
                continue
            update = mapping(block, action[2][0])
            if 18 in update:
                return integers(block, mapping(block, update[18][0])[2][0])
    raise SystemExit("no proposed cost model")


def genesis_models(network):
    base = Path(os.environ["MARROW_CACHE"]) / "profiles" / f"vector-{network}" / "genesis"
    alonzo = json.loads(next(base.rglob("*alonzo*.json")).read_text())["costModels"]
    conway = json.loads(next(base.rglob("*conway*.json")).read_text())["plutusV3CostModel"]
    v1 = alonzo["PlutusV1"]
    # A genesis map is read in the order of the parameter names.
    v1 = [v1[name] for name in sorted(v1)] if isinstance(v1, dict) else v1
    return {"v1": v1, "v2": alonzo["PlutusV2"], "v3": conway}


def item(major, value):
    if value < 24:
        return bytes([major << 5 | value])
    for info, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if value < 1 << (8 * size):
            return bytes([major << 5 | info]) + value.to_bytes(size, "big")


def integer(v):
    return item(0, v) if v >= 0 else item(1, -1 - v)


def views(languages, models):
    out = item(5, len(languages))
    for language in (2, 3):
        if language in languages:
            model = models[f"v{language}"]
            out += integer(language - 1) + item(4, len(model)) + b"".join(map(integer, model))
    if 1 in languages:
        inner = b"\x9f" + b"".join(map(integer, models["v1"])) + b"\xff"
        out += b"\x41\x00" + item(2, len(inner)) + inner
    return out


def script_data_hash(case, models):
    w = bytes.fromhex(case["witnesses"])
    fields = mapping(w, 0)
    redeemers = w[fields[5][0]:fields[5][1]] if 5 in fields else (b"\xa0" if case["kind"] == 7 else b"\x80")
    data = w[fields[4][0]:fields[4][1]] if 4 in fields else b""
    return b2b(redeemers + data + views(case["languages"], models)).hex()


def build(name, directory):
    network, chunk, slot, index, languages, producers = CASES[name]
    block = txseq.chunk_block(directory, chunk, slot)
    kind, txs, _ = transactions(block)
    body, wits = txs[index]
    fields = mapping(block, body[0])
    made = {}
    for c, s in producers:
        other = txseq.chunk_block(directory, c, s)
        other_kind, other_txs, invalid = transactions(other)
        for i, (b, _) in enumerate(other_txs):
            created, returned = outputs_of(other, b)
            txid = b2b(other[b[0]:b[1]])
            if i in invalid:
                if returned is not None:
                    made[(txid, len(created))] = (other_kind, returned)
            else:
                for n, raw in enumerate(created):
                    made[(txid, n)] = (other_kind, raw)

    def resolve(key):
        return [{"kind": made[r][0], "cbor": made[r][1].hex()} for r in refs(block, fields, key)]

    created, returned = outputs_of(block, body)
    if returned is not None:
        created.append(returned)
    declared = content(block, fields[11][0]).hex()
    return {
        "name": name,
        "source": f"public Vector {network}, ImmutableDB chunk {chunk:05}, slot {slot}, transaction {index}",
        "network": network,
        "kind": kind,
        "witnesses": block[wits[0]:wits[1]].hex(),
        "declared": declared,
        "languages": languages,
        "spent": resolve(0),
        "referenced": resolve(18),
        "created": [{"kind": kind, "cbor": raw.hex()} for raw in created],
    }


def main():
    path = HERE / "facts.json"
    if len(sys.argv) == 3:
        directories = {"testnet": Path(sys.argv[1]), "mainnet": Path(sys.argv[2])}
        testnet = {"network": "testnet", **genesis_models("testnet")}
        testnet["v3"] = proposed_v3(txseq.chunk_block(directories["testnet"], *PROPOSAL))
        mainnet = {"network": "mainnet", **genesis_models("mainnet")}
        cases = [build(name, directories[CASES[name][0]]) for name in CASES]
        lines = ",\n".join("    " + json.dumps(v, separators=(",", ":")) for v in (testnet, mainnet))
        body = ",\n".join("    " + json.dumps(case) for case in cases)
        txseq.keep(path, f'{{"models": [\n{lines}\n], "cases": [\n{body}\n]}}\n'.encode())
    facts = json.loads(path.read_text())
    models = {m["network"]: m for m in facts["models"]}
    for case in facts["cases"]:
        assert script_data_hash(case, models[case["network"]]) == case["declared"], case["name"]
        print("script data hash reproduced:", case["name"])


if __name__ == "__main__":
    main()
