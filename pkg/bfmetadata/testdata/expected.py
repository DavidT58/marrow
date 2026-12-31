#!/usr/bin/env python3
"""The independent reading behind the expected values of metadata_tests.blood.

It reads the fixtures with its own CBOR reader and writes the response bodies that
cardano-db-sync and Blockfrost's reference server give for them. Run from the repository root:
it writes pkg/bfmetadata/testdata/expected.json and prints the page digests of the test.
"""
import hashlib
import json
import struct
import sys
import threading

AUXILIARY = [
    "cardano-shelley-map", "cardano-mary-map", "cardano-mary-list", "cardano-alonzo-list",
    "cardano-alonzo-plutus", "cardano-conway-map-form", "prime-mainnet-babbage-scripts",
    "prime-testnet-babbage-empty", "vector-testnet-babbage-map-form", "vector-mainnet-conway-map",
]
# The stored blocks that the test projects, at heights 1 to 3.
BLOCKS = ["vector-testnet-babbage-13223208", "vector-testnet-conway-38586337", "preview-conway-4821137"]


class Map(list):
    """A CBOR map: its pairs in the order written."""


def head(b, i):
    major, ai = b[i] >> 5, b[i] & 31
    i += 1
    if ai < 24:
        return major, ai, i
    if ai <= 27:
        size = 1 << (ai - 24)
        return major, int.from_bytes(b[i:i + size], "big"), i + size
    assert ai == 31
    return major, None, i


def more(b, i, count, read):
    return b[i] != 0xFF if count is None else read < count


def item(b, i):
    """The value at i and the offset after it."""
    major, arg, i = head(b, i)
    if major == 0:
        return arg, i
    if major == 1:
        return -1 - arg, i
    if major in (2, 3):
        if arg is None:
            out = b""
            while b[i] != 0xFF:
                _, n, i = head(b, i)
                out += b[i:i + n]
                i += n
            i += 1
        else:
            out, i = b[i:i + arg], i + arg
        return (out if major == 2 else out.decode()), i
    if major in (4, 5):
        out = [] if major == 4 else Map()
        while more(b, i, arg, len(out)):
            if major == 4:
                v, i = item(b, i)
            else:
                k, i = item(b, i)
                val, i = item(b, i)
                v = (k, val)
            out.append(v)
        return out, i + (arg is None)
    if major == 6:
        v, i = item(b, i)
        return (arg, v), i
    return {20: False, 21: True, 22: None}[arg], i


def span(b, i):
    return item(b, i)[1]


# The JSON of db-sync, as cardano-api's metadataValueToJsonNoSchema writes it.

def nesting(v):
    """This node keeps no JSON past 8 structured keys nested in one another; db-sync does."""
    if isinstance(v, Map):
        return max([0] + [max(1 + nesting(k) if isinstance(k, list) else 0, nesting(val)) for k, val in v])
    if isinstance(v, list):
        return max([0] + [nesting(x) for x in v])
    return 0


def quote(s):
    return json.dumps(s, ensure_ascii=False)


def text(v, in_key):
    if isinstance(v, int):
        return str(v)
    if isinstance(v, bytes):
        return quote("0x" + v.hex())
    if isinstance(v, str):
        return quote(v)
    if isinstance(v, Map):
        # The last of a repeated key stays; inside a key, aeson writes the keys in byte order.
        kept = {key(k): text(val, in_key) for k, val in v}
        order = [key(k) for k, _ in v]
        order = [k for n, k in enumerate(order) if k not in order[n + 1:]]
        if in_key:
            order.sort(key=str.encode)
        return "{" + ",".join(quote(k) + ":" + kept[k] for k in order) + "}"
    return "[" + ",".join(text(x, in_key) for x in v) + "]"


def key(k):
    if isinstance(k, int):
        return str(k)
    if isinstance(k, bytes):
        return "0x" + k.hex()
    if isinstance(k, str):
        return k
    return text(k, True)


def value_json(v):
    return "null" if nesting(v) > 8 else text(v, False)


# The canonical CBOR of the ledger's metadata.

def encode_head(major, n):
    if n < 24:
        return bytes([major << 5 | n])
    for ai, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if n < 1 << (8 * size):
            return bytes([major << 5 | ai]) + n.to_bytes(size, "big")
    raise ValueError(n)


def canonical(v):
    if isinstance(v, int):
        return encode_head(0, v) if v >= 0 else encode_head(1, -1 - v)
    if isinstance(v, bytes):
        return encode_head(2, len(v)) + v
    if isinstance(v, str):
        return encode_head(3, len(v.encode())) + v.encode()
    if isinstance(v, Map):
        return encode_head(5, len(v)) + b"".join(canonical(k) + canonical(val) for k, val in v)
    return encode_head(4, len(v)) + b"".join(canonical(x) for x in v)


def metadata(aux):
    """The labels of auxiliary data in numeric order, the last of a repeated one."""
    data, end = item(aux, 0)
    assert end == len(aux)
    if isinstance(data, tuple):
        tag, fields = data
        assert tag == 259
        data = dict(fields).get(0, Map())
    elif not isinstance(data, Map):
        data = data[0]
    return dict(sorted(dict(data).items()))


def cbor_fields(label, v):
    data = (encode_head(5, 1) + encode_head(0, label) + canonical(v)).hex()
    return '"cbor_metadata":"\\\\x%s","metadata":"%s"' % (data, data)


def tx_body(aux, binary):
    rows = []
    for label, v in metadata(aux).items():
        field = cbor_fields(label, v) if binary else '"json_metadata":' + value_json(v)
        rows.append('{"label":"%d",%s}' % (label, field))
    return "[" + ",".join(rows) + "]"


def block_transactions(b):
    """(transaction id, auxiliary data or None) of each valid transaction of [kind, block]."""
    _, _, i = head(b, 0)
    kind, i = item(b, i)
    _, _, i = head(b, i)
    i = span(b, i)  # header
    _, count, i = head(b, i)
    bodies = []
    while more(b, i, count, len(bodies)):
        end = span(b, i)
        bodies.append(b[i:end])
        i = end
    i += count is None
    i = span(b, i)  # witness sets
    _, count, i = head(b, i)
    auxiliary = {}
    seen = 0
    while more(b, i, count, seen):
        index, i = item(b, i)
        end = span(b, i)
        auxiliary[index] = b[i:end]
        i = end
        seen += 1
    i += count is None
    invalid = item(b, i)[0] if kind >= 5 else []
    return [(digest(body), auxiliary.get(n)) for n, body in enumerate(bodies) if n not in invalid]


def digest(data):
    return hashlib.blake2b(data.encode() if isinstance(data, str) else data, digest_size=32).hexdigest()


def main():
    samples = []
    for name in AUXILIARY:
        with open("fixtures/auxiliary/%s.cbor" % name, "rb") as f:
            data = f.read()
        _, _, i = head(data, 0)
        i = span(data, i)  # era
        i = span(data, i)  # body
        aux = data[i:span(data, i)]
        samples.append({"name": name, "json": digest(tx_body(aux, False)), "cbor": digest(tx_body(aux, True))})
    with open("pkg/bfmetadata/testdata/expected.json", "w") as f:
        json.dump({"samples": samples}, f, indent=1)

    rows = []
    for height, name in enumerate(BLOCKS, 1):
        with open("fixtures/txseq/%s.cbor" % name, "rb") as f:
            data = f.read()
        for tx, (tx_id, aux) in enumerate(block_transactions(data)):
            if aux is not None:
                rows += [(label, height, tx, tx_id, v) for label, v in metadata(aux).items()]

    def page(label, binary, number=1, count=100, descending=False):
        found = sorted((r for r in rows if r[0] == label), key=lambda r: r[1:3], reverse=descending)
        out = []
        for _, _, _, tx_id, v in found[(number - 1) * count:number * count]:
            field = cbor_fields(label, v) if binary else '"json_metadata":' + value_json(v)
            out.append('{"tx_hash":"%s",%s}' % (tx_id, field))
        return "[" + ",".join(out) + "]"

    for args in [
        (1, False), (1, True), (1, False, 2, 2, True), (1, True, 2, 1), (674, True), (721, False),
        (721, True), (55534473, False), (55534473, True),
    ]:
        print(args, digest(page(*args)))
    print("label 674", page(674, False))


if __name__ == "__main__":
    sys.setrecursionlimit(400_000)
    threading.stack_size(512 * 1024 * 1024)
    thread = threading.Thread(target=main)
    thread.start()
    thread.join()
