#!/usr/bin/env python3
"""Rebuild vectors.json, the output, mint and transaction samples of pkg/outputs. The expected
facts come from the reading of the bytes in this script, which is independent of pkg/outputs, and
each recorded transaction must conserve value. Review the diff after a run.

    python3 fixtures/outputs/make.py [VECTOR_TESTNET_IMMUTABLE_DIR]

The golden blocks come from their pinned source. The Vector testnet samples come from the closed
chunks of a public Vector testnet ImmutableDB; without that directory the recorded bytes are read
in place.
"""
import hashlib
import json
import sys
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE / "vectors.json"

# ouroboros-consensus golden blocks (Apache-2.0), the reference encoder's own examples.
GOLDEN = (
    "https://raw.githubusercontent.com/IntersectMBO/ouroboros-consensus/"
    "88ae3dbc203891130b77247d9efd0f5606da1533/ouroboros-consensus-cardano/golden/cardano/disk/"
)
GOLDEN_BLOCKS = ["Shelley", "Allegra", "Mary", "Alonzo", "Babbage", "Conway"]

# name: (chunk, slot, transaction id prefix, output index, "collateral_return" or "mint")
SAMPLES = {
    "babbage-datum-hash": (586, 12674279, "d6769f6b3a931c45", 0),
    "babbage-inline-datum": (118, 2555611, "9c6609f2e1af06da", 0),
    "babbage-plutus-v2-script": (134, 2910195, "bae9fb18c5887fbc", 0),
    "babbage-empty-name": (592, 12797594, "b94e5f02a418f86e", 0),
    "babbage-mint-burn": (118, 2555490, "6d3a5f8456d9e60e", "mint"),
    "babbage-mint": (844, 18239886, "a7f5f71af3cd9236", "mint"),
    "conway-datum-hash": (982, 21215211, "6243e243bcfbbd54", 0),
    "conway-inline-int": (982, 21215277, "ed25b13391f26ecd", 0),
    "conway-inline-constr": (1012, 21861238, "4c243a6cf7f5e9ed", 0),
    "conway-inline-bytes": (1072, 23155889, "a83946259adc3771", 0),
    "conway-inline-constr-125": (1072, 23155580, "d03090126714bdbb", 0),
    "conway-plutus-v3-script": (1072, 23162523, "2f752d631001d578", 0),
    "conway-name-32": (976, 21090349, "888deb046fed1554", 0),
    "conway-empty-name": (988, 21358821, "b3013e555d21bcc2", 0),
    "conway-two-policies": (982, 21222894, "5d09b786e8cd06cf", 0),
    "conway-collateral-return": (988, 21340808, "7ffaa861ac42427f", "collateral_return"),
    "conway-mint": (988, 21358812, "07f343889f1cc451", "mint"),
    "conway-mint-burn": (988, 21360469, "352093cc854f9a92", "mint"),
}

# name: ((chunk, slot, transaction id prefix), [(chunk, slot, transaction id prefix, index)]):
# a transaction that only mints and pays a fee, and the outputs that it spends.
TRANSACTIONS = {
    "babbage-burn": (
        (118, 2557156, "21b72d6530bd4923"),
        [(118, 2555798, "c302726192616644", 0), (118, 2555798, "c302726192616644", 1)],
    ),
    "conway-burn": (
        (988, 21360553, "91c33c91c9788846"),
        [(988, 21360469, "352093cc854f9a92", 1), (988, 21360519, "a252b70d12ca43ef", 0),
         (988, 21360519, "a252b70d12ca43ef", 1)],
    ),
    "conway-two-policy-mint": (
        (1924, 41567593, "2a09612bf1424e63"),
        [(1924, 41567507, "1cbcf226867634cb", 2), (1924, 41567507, "1cbcf226867634cb", 3),
         (1924, 41567507, "1cbcf226867634cb", 4)],
    ),
}


def head(b, at):
    """The major type, argument (None: indefinite) and end of the CBOR head at `at`."""
    major, info = b[at] >> 5, b[at] & 31
    if info < 24:
        return major, info, at + 1
    if info == 31:
        return major, None, at + 1
    size = 1 << (info - 24)
    return major, int.from_bytes(b[at + 1:at + 1 + size], "big"), at + 1 + size


def skip(b, at):
    """The end of the item at `at`."""
    pending = [1]
    while pending:
        if pending[-1] is None and b[at] == 0xFF:
            pending.pop()
            at += 1
        else:
            if pending[-1] is not None:
                pending[-1] -= 1
            major, value, at = head(b, at)
            if major in (2, 3) and value is not None:
                at += value
            elif major in (2, 3, 4, 5):
                pending.append(value if value is None or major != 5 else 2 * value)
            elif major == 6:
                pending.append(1)
        while pending and pending[-1] == 0:
            pending.pop()
    return at


def items(b, at):
    """The spans of the elements of the array or map at `at`; a map alternates keys and values."""
    major, count, at = head(b, at)
    assert major in (4, 5)
    if count is not None and major == 5:
        count *= 2
    spans = []
    while (b[at] != 0xFF) if count is None else (len(spans) < count):
        end = skip(b, at)
        spans.append((at, end))
        at = end
    return spans


def fields(b, at):
    """The map at `at` as {key: span}."""
    spans = items(b, at)
    return {uint(b, spans[i][0]): spans[i + 1] for i in range(0, len(spans), 2)}


def uint(b, at):
    major, value, _ = head(b, at)
    assert major == 0
    return value


def integer(b, at):
    major, value, _ = head(b, at)
    assert major in (0, 1)
    return value if major == 0 else -1 - value


def byte_string(b, at):
    major, value, start = head(b, at)
    assert major == 2 and value is not None
    return bytes(b[start:start + value])


def tagged24(b, at):
    major, value, start = head(b, at)
    assert major == 6 and value == 24
    return byte_string(b, start)


def multiasset(b, at):
    """A normalized {(policy, name): quantity}: sorted keys, later entries replace earlier ones."""
    policies = {}
    spans = items(b, at)
    for i in range(0, len(spans), 2):
        names = items(b, spans[i + 1][0])
        policies[byte_string(b, spans[i][0])] = {
            byte_string(b, names[j][0]): integer(b, names[j + 1][0]) for j in range(0, len(names), 2)
        }
    return sorted(
        (policy, name, quantity)
        for policy, assets in policies.items()
        for name, quantity in assets.items()
        if quantity != 0
    )


def asset_facts(assets):
    return [{"policy": p.hex(), "name": n.hex(), "quantity": q} for p, n, q in assets]


def value_facts(b, at):
    major, _, _ = head(b, at)
    if major == 0:
        return uint(b, at), []
    coin, ma = items(b, at)
    return uint(b, coin[0]), multiasset(b, ma[0])


def output_facts(b):
    assert skip(b, 0) == len(b)
    facts = {"datum_hash": None, "inline_datum": None, "script_language": None, "script": None}
    major, _, _ = head(b, 0)
    if major == 4:
        parts = items(b, 0)
        address, value = parts[0][0], parts[1][0]
        if len(parts) == 3:
            facts["datum_hash"] = byte_string(b, parts[2][0]).hex()
    else:
        parts = fields(b, 0)
        address, value = parts[0][0], parts[1][0]
        if 2 in parts:
            kind, datum = items(b, parts[2][0])
            if uint(b, kind[0]) == 0:
                facts["datum_hash"] = byte_string(b, datum[0]).hex()
            else:
                facts["inline_datum"] = tagged24(b, datum[0]).hex()
        if 3 in parts:
            script = tagged24(b, parts[3][0])
            language, body = items(script, 0)
            facts["script_language"] = uint(script, language[0])
            facts["script"] = (
                script[body[0]:body[1]] if uint(script, language[0]) == 0 else byte_string(script, body[0])
            ).hex()
    coin, assets = value_facts(b, value)
    return {"address": byte_string(b, address).hex(), "coin": coin, "assets": asset_facts(assets), **facts}


def transactions_of(block):
    """[(body span, output spans, collateral return span, mint span)] of a wrapped block."""
    wrapper = items(block, 0)
    kind = uint(block, wrapper[0][0])
    segments = items(block, wrapper[1][0])
    result = []
    for start, end in items(block, segments[1][0]):
        body = fields(block, start)
        result.append((
            (start, end),
            items(block, body[1][0]) if 1 in body else [],
            body.get(16),
            body.get(9),
        ))
    return kind, result


def slot_of(block):
    wrapper = items(block, 0)
    header = items(block, items(block, wrapper[1][0])[0][0])
    return uint(block, items(block, header[0][0])[1][0])


class Chain:
    def __init__(self, directory):
        self.directory = Path(directory).expanduser()
        self.chunks = {}

    def block(self, chunk, slot):
        data = self.chunks.get(chunk)
        if data is None:
            data = self.chunks[chunk] = (self.directory / f"{chunk:05d}.chunk").read_bytes()
        at = 0
        while at < len(data):
            end = skip(data, at)
            block = data[at:end]
            if uint(block, items(block, 0)[0][0]) >= 2 and slot_of(block) == slot:
                return block
            at = end
        raise SystemExit(f"no block at slot {slot} in chunk {chunk}")

    def transaction(self, chunk, slot, prefix):
        block = self.block(chunk, slot)
        kind, txs = transactions_of(block)
        for tx in txs:
            body = block[tx[0][0]:tx[0][1]]
            if hashlib.blake2b(body, digest_size=32).hexdigest().startswith(prefix):
                return kind, block, tx
        raise SystemExit(f"no transaction {prefix} at slot {slot}")


def cut(block, span):
    return block[span[0]:span[1]]


def source(chunk, slot, prefix, what):
    where = what if isinstance(what, str) else f"output {what}"
    return f"public Vector testnet, ImmutableDB chunk {chunk:05d}, slot {slot}, tx {prefix}, {where}"


def mint_entry(name, kind, src, data):
    return {"name": name, "kind": kind, "source": src, "cbor": data.hex(), "assets": asset_facts(multiasset(data, 0))}


def golden_vectors():
    outputs, mints = [], []
    for era in GOLDEN_BLOCKS:
        with urllib.request.urlopen(GOLDEN + "Block_" + era) as reply:
            block = reply.read()
        kind, txs = transactions_of(block)
        seen = set()
        for t, (_, outs, _, mint) in enumerate(txs):
            for i, span in enumerate(outs):
                data = cut(block, span)
                if data not in seen:
                    seen.add(data)
                    name = f"golden-{era.lower()}-{t}-{i}"
                    src = f"ouroboros-consensus golden Block_{era}, transaction {t}, output {i}"
                    outputs.append({"name": name, "kind": kind, "source": src, "cbor": data.hex(), **output_facts(data)})
            if mint is not None and era != "Allegra":
                src = f"ouroboros-consensus golden Block_{era}, transaction {t}, mint"
                mints.append(mint_entry(f"golden-{era.lower()}-{t}-mint", kind, src, cut(block, mint)))
    return outputs, mints


def sample_vectors(chain, recorded):
    outputs, mints, transactions = [], [], []
    for name, (chunk, slot, prefix, what) in SAMPLES.items():
        if chain is None:
            data, kind = bytes.fromhex(recorded[name]["cbor"]), recorded[name]["kind"]
        else:
            kind, block, (_, outs, collateral, mint) = chain.transaction(chunk, slot, prefix)
            span = mint if what == "mint" else collateral if what == "collateral_return" else outs[what]
            data = cut(block, span)
        src = source(chunk, slot, prefix, what)
        if what == "mint":
            mints.append(mint_entry(name, kind, src, data))
        else:
            outputs.append({"name": name, "kind": kind, "source": src, "cbor": data.hex(), **output_facts(data)})
    for name, ((chunk, slot, prefix), spent) in TRANSACTIONS.items():
        if chain is None:
            entry = recorded[name]
        else:
            kind, block, (body, outs, _, mint) = chain.transaction(chunk, slot, prefix)
            body = cut(block, body)
            spent_outputs = []
            for c, s, p, i in spent:
                k, b, (_, o, _, _) = chain.transaction(c, s, p)
                spent_outputs.append({"kind": k, "cbor": cut(b, o[i]).hex()})
            entry = {
                "name": name,
                "kind": kind,
                "source": source(chunk, slot, prefix, "body"),
                "fee": uint(body, fields(body, 0)[2][0]),
                "mint": cut(block, mint).hex(),
                "inputs": spent_outputs,
                "outputs": [cut(block, o).hex() for o in outs],
            }
        check_conservation(entry)
        transactions.append(entry)
    return outputs, mints, transactions


def check_conservation(entry):
    """Coin and each asset of the spent outputs and the mint equal those of the outputs and the fee."""
    net = {}

    def add(data, sign):
        facts = output_facts(bytes.fromhex(data))
        net["coin"] = net.get("coin", 0) + sign * facts["coin"]
        for asset in facts["assets"]:
            key = (asset["policy"], asset["name"])
            net[key] = net.get(key, 0) + sign * asset["quantity"]

    for spent in entry["inputs"]:
        add(spent["cbor"], 1)
    for output in entry["outputs"]:
        add(output, -1)
    net["coin"] -= entry["fee"]
    mint = bytes.fromhex(entry["mint"])
    for p, n, q in multiasset(mint, 0):
        net[(p.hex(), n.hex())] = net.get((p.hex(), n.hex()), 0) + q
    assert all(v == 0 for v in net.values()), (entry["name"], net)


def main():
    chain = Chain(sys.argv[1]) if len(sys.argv) > 1 else None
    recorded = {}
    if OUT.exists():
        old = json.loads(OUT.read_text())
        recorded = {e["name"]: e for key in ("outputs", "mints", "transactions") for e in old[key]}
    golden_outputs, golden_mints = golden_vectors()
    outputs, mints, transactions = sample_vectors(chain, recorded)
    result = {"outputs": golden_outputs + outputs, "mints": golden_mints + mints, "transactions": transactions}
    OUT.write_text(json.dumps(result, indent=1) + "\n")
    print(f"{len(result['outputs'])} outputs, {len(result['mints'])} mints, {len(transactions)} transactions")


if __name__ == "__main__":
    main()
