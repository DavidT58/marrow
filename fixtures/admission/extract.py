#!/usr/bin/env python3
"""Extract signed transactions for admission tests from a closed Prime testnet ImmutableDB, with
facts that are read without any Blood code. Read only: it signs and submits nothing. Run from the
repository root:

    python3 fixtures/admission/extract.py PRIME_TESTNET_IMMUTABLE_DIR

Each payload is the transaction as a node sends it, `[body, witnesses, validity, auxiliary]`,
without the era wrapper. The blocks hold these parts apart; only the array head and the validity
flag are written here. The genesis files come from their pinned source. A missing output is
written; an existing one must match.
"""
import hashlib
import importlib.util
import json
import sys
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("txseq_fetch", HERE.parent / "txseq" / "fetch.py")
seq = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(seq)

# The configuration of the prime-testnet profile, fixtures/profiles/manifest.json.
GENESIS = (
    "https://raw.githubusercontent.com/Apex-Fusion/prime-docker/"
    "d915b298b4225d5e8b85869e25fdb8ffe3fcfd9e/testnet/node-10.1.4/config/node/genesis/"
)
FILES = {
    "byron/genesis.json": "46e5d00f8a8c13234b0d160d2691c967a1231988d962024d6594bf0900843de1",
    "shelley/genesis.json": "dc6d3bbcaf564c1f19a311bf5464bde7a00c20785d2fda816dbddf7f05c904c1",
}

# name: (chunk, slot, index of the transaction in the block)
TXS = {
    "prime-testnet-584847": (27, 584847, 0),  # the first transaction of the chain
    "prime-testnet-585487": (27, 585487, 0),
    "prime-testnet-1015768": (47, 1015768, 0),
}

BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def base58(text):
    value = 0
    for char in text:
        value = value * 58 + BASE58.index(char)
    zeros = len(text) - len(text.lstrip("1"))
    return bytes(zeros) + value.to_bytes((value.bit_length() + 7) // 8, "big")


def genesis_file(path):
    with urllib.request.urlopen(GENESIS + path, timeout=60) as response:
        data = response.read()
    if hashlib.sha256(data).hexdigest() != FILES[path]:
        raise SystemExit(f"{path} does not have the pinned digest")
    return json.loads(data)


def fields(block, at):
    """The values of a map with unsigned keys, by key, as (start, end)."""
    items, _ = seq.entries(block, at, 5)
    return {seq.head(block, k[0])[1]: v for k, v in zip(items[::2], items[1::2])}


def uint(block, at):
    major, value, _ = seq.head(block, at)
    assert major == 0, "expected an unsigned integer"
    return value


def string(block, at):
    major, length, start = seq.head(block, at)
    assert major == 2, "expected a byte string"
    return block[start:start + length]


def untag(block, at):
    major, _, inner = seq.head(block, at)
    return inner if major == 6 else at


def transaction(block, index):
    """The payload and the facts of transaction `index` of a Babbage block."""
    assert block[1] == 6, "not a Babbage block"
    bodies, witnesses_at = seq.entries(block, seq.segments_at(block), 4)
    witnesses, aux_at = seq.entries(block, witnesses_at, 4)
    pairs, invalid_at = seq.entries(block, aux_at, 5)
    invalid = [uint(block, a) for a, _ in seq.entries(block, invalid_at, 4)[0]]
    aux = {uint(block, k[0]): block[v[0]:v[1]] for k, v in zip(pairs[::2], pairs[1::2])}
    body = block[slice(*bodies[index])]
    wits = block[slice(*witnesses[index])]
    payload = b"\x84" + body + wits + (b"\xf4" if index in invalid else b"\xf5") + aux.get(index, b"\xf6")

    body_fields = fields(block, bodies[index][0])
    assert set(body_fields) <= {0, 1, 2, 3, 4}, "more than inputs, outputs, fee, TTL and certificates"
    inputs = []
    for start, _ in seq.entries(block, untag(block, body_fields[0][0]), 4)[0]:
        ref, _ = seq.entries(block, start, 4)
        inputs.append({"txid": string(block, ref[0][0]).hex(), "index": uint(block, ref[1][0])})
    outputs = []
    for start, _ in seq.entries(block, body_fields[1][0], 4)[0]:
        output, _ = seq.entries(block, start, 4)
        assert len(output) == 2, "not a legacy output of an address and lovelace"
        outputs.append({"address": string(block, output[0][0]).hex(), "lovelace": uint(block, output[1][0])})
    certificates = []
    if 4 in body_fields:
        for start, _ in seq.entries(block, body_fields[4][0], 4)[0]:
            certificate, _ = seq.entries(block, start, 4)
            assert uint(block, certificate[0][0]) == 0, "not a stake registration"
            certificates.append("stake registration")

    # [vkey, signature] for key 0, [public key, signature, chain code, attributes] for key 2.
    kinds, signature_at = [], None
    wit_at = 1 + len(body)
    for key, (start, _) in fields(block, witnesses[index][0]).items():
        assert key in (0, 2), "a witness that is not a key"
        for witness, _ in seq.entries(block, untag(block, start), 4)[0]:
            kinds.append("vkey" if key == 0 else "bootstrap")
            signature = seq.entries(block, witness, 4)[0][1][0]
            if signature_at is None:
                signature_at = wit_at + seq.head(block, signature)[2] - witnesses[index][0]
    return payload, {
        "txid": seq.b2b(body).hex(),
        "inputs": inputs,
        "outputs": outputs,
        "fee": uint(block, body_fields[2][0]),
        "invalid_before": None,
        "invalid_hereafter": uint(block, body_fields[3][0]),
        "certificates": certificates,
        "witnesses": kinds,
        # The ledger does not count the validity flag in the size.
        "size": len(payload) - 1,
        "signature_at": signature_at,
    }


def keep(path, content):
    if not path.exists():
        path.write_bytes(content)
    elif path.read_bytes() != content:
        raise SystemExit(f"{path.name} differs from its source")


def main():
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    directory = Path(sys.argv[1])
    byron = genesis_file("byron/genesis.json")
    shelley = genesis_file("shelley/genesis.json")
    params = shelley["protocolParams"]

    # The unspent outputs of the Byron genesis: the id is the hash of the address bytes.
    unspent = {}
    for address, lovelace in byron["nonAvvmBalances"].items():
        raw = base58(address)
        unspent[(seq.b2b(raw).hex(), 0)] = {"address": raw.hex(), "lovelace": int(lovelace)}
    genesis_outputs = dict(unspent)

    facts, first_input = [], None
    for name, (chunk, slot, index) in TXS.items():
        block = seq.chunk_block(directory, chunk, slot)
        payload, tx = transaction(block, index)
        keep(HERE / f"{name}.cbor", payload)
        # The transactions form a tree from the genesis: resolve and spend in order.
        spent = 0
        for ref in tx["inputs"]:
            key = (ref["txid"], ref["index"])
            if key in genesis_outputs:
                first_input = {"txid": key[0], "index": key[1], **genesis_outputs[key]}
            output = unspent.pop(key)
            ref.update(output)
            spent += output["lovelace"]
        made = sum(output["lovelace"] for output in tx["outputs"])
        deposit = params["keyDeposit"] * len(tx["certificates"])
        assert spent == made + tx["fee"] + deposit, f"{name}: value is not conserved"
        min_fee = params["minFeeA"] * tx["size"] + params["minFeeB"]
        assert tx["fee"] >= min_fee and tx["size"] <= params["maxTxSize"], f"{name}: fee or size"
        for i, output in enumerate(tx["outputs"]):
            unspent[(tx["txid"], i)] = output
        facts.append({"name": name, "slot": slot, "min_fee": min_fee, **tx})

    names = [tx["name"] for tx in facts]
    expiry = facts[0]["invalid_hereafter"]
    assert expiry == min(tx["invalid_hereafter"] for tx in facts)
    document = {
        "network": "prime-testnet",
        "era": "Babbage",
        "genesis": {"source": GENESIS, "sha256": FILES, "input": first_input},
        "cases": [
            {"apply": names, "slot": facts[0]["slot"], "expect": "all accepted"},
            {"apply": names[:2], "slot": facts[0]["slot"], "expect": "accepted, the second spends output 0 of the first"},
            {"apply": [names[0], names[0]], "slot": facts[0]["slot"], "expect": "second refused: its input is spent"},
            {"apply": [names[1]], "slot": facts[0]["slot"], "expect": "refused: unknown input, its parent is missing"},
            {"apply": [names[0]], "slot": expiry - 1, "expect": "accepted: last valid slot"},
            {"apply": [names[0]], "slot": expiry, "expect": "refused: outside the validity interval"},
            {
                "apply": [names[0]],
                "slot": facts[0]["slot"],
                "change": "flip bit 0 of payload byte signature_at",
                "expect": "refused: invalid witness, the transaction id does not change",
            },
        ],
        "txs": facts,
    }
    keep(HERE / "facts.json", (json.dumps(document, indent=2) + "\n").encode())


if __name__ == "__main__":
    main()
