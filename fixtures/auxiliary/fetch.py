#!/usr/bin/env python3
"""Rebuild the transaction samples of pkg/auxiliary and the facts that its tests compare, from a
reading of the data that is independent of the package. Run from the repository root:

    python3 fixtures/auxiliary/fetch.py [NETWORK=IMMUTABLE_DIR]...

NETWORK is vector-mainnet, vector-testnet, prime-mainnet or prime-testnet. A sample of a network
without its ImmutableDB directory is checked in place. The Cardano samples are always fetched from
their pinned source. A missing sample or facts file is written, an existing one must match.

Each `<name>.cbor` is the CBOR array [era, body, auxiliary data] of one transaction, both items
exactly as its block writes them. facts.json records the BLAKE2b-256 of the auxiliary data, which
equals the hash in the body, the metadata labels, the number of native scripts, the language of
each Plutus script and the BLAKE2b-256 of the metadata values (by label), native scripts and Plutus
programs, as written, in that order.
"""
import importlib.util
import json
import sys
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("txseq_fetch", HERE.parent / "txseq" / "fetch.py")
txseq = importlib.util.module_from_spec(spec)
spec.loader.exec_module(txseq)
head, skip, entries, b2b = txseq.head, txseq.skip, txseq.entries, txseq.b2b

# name: (network, chunk, slot, transaction)
CHAIN = {
    "vector-testnet-babbage-map-form": ("vector-testnet", 244, 5281357, 0),
    "vector-mainnet-conway-map": ("vector-mainnet", 905, 19550974, 0),
    "prime-mainnet-babbage-scripts": ("prime-mainnet", 1501, 32422495, 0),
    "prime-testnet-babbage-empty": ("prime-testnet", 322, 6963552, 0),
}

# pallas test data (Apache-2.0), hex text of wrapped Cardano mainnet blocks: (file, transaction).
# The file names do not name the era.
PALLAS = "https://raw.githubusercontent.com/txpipe/pallas/ea497d5657eb4753fd2d5dda6517cf76306a47c5"
CARDANO = {
    "cardano-shelley-map": ("alonzo18", 0),
    "cardano-mary-map": ("alonzo13", 0),
    "cardano-mary-list": ("alonzo19", 0),
    "cardano-alonzo-plutus": ("alonzo12", 5),
    "cardano-alonzo-list": ("alonzo21", 86),
    "cardano-conway-map-form": ("conway1", 0),
}


def cut(block, index):
    """The CBOR array [era, body, auxiliary data] of transaction `index` of a wrapped block."""
    _, _, at = head(block, 0)
    _, kind, _ = head(block, at)
    bodies, witnesses_at = entries(block, txseq.segments_at(block), 4)
    _, aux_at = entries(block, witnesses_at, 4)
    pairs, _ = entries(block, aux_at, 5)
    found = [value for key, value in zip(pairs[::2], pairs[1::2]) if head(block, key[0])[1] == index]
    assert len(found) == 1, "auxiliary data of the transaction"
    a, z = bodies[index]
    c, d = found[0]
    return bytes([0x83, kind]) + block[a:z] + block[c:d]


def items(b, at, major):
    return [b[a:z] for a, z in entries(b, at, major)[0]]


def content(b):
    """The bytes of a definite string."""
    major, length, start = head(b, 0)
    assert major == 2 and length is not None
    return b[start:start + length]


def facts(sample):
    assert sample[0] == 0x83
    kind = sample[1]
    end = skip(sample, 2)
    body, data = sample[2:end], sample[end:]
    assert skip(sample, end) == len(sample)

    metadata, native, plutus = data, [], []
    major, tag, at = head(data, 0)
    if major == 4:
        metadata, scripts = items(data, 0, 4)
        native = items(scripts, 0, 4)
    elif major == 6:
        assert tag == 259
        fields = items(data, at, 5)
        metadata = b"\xa0"
        for key, value in zip(fields[::2], fields[1::2]):
            field = head(key, 0)[1]
            if field == 0:
                metadata = value
            elif field == 1:
                native = items(value, 0, 4)
            else:
                plutus += [(field - 1, content(script)) for script in items(value, 0, 4)]

    pairs = items(metadata, 0, 5)
    labels = {head(key, 0)[1]: value for key, value in zip(pairs[::2], pairs[1::2])}
    claimed = [content(v) for k, v in zip(*[iter(items(body, 0, 5))] * 2) if head(k, 0)[1] == 7]
    assert claimed == [b2b(data)], "the body does not commit to the auxiliary data"
    parts = [labels[label] for label in sorted(labels)] + native + [program for _, program in plutus]
    return {
        "kind": kind,
        "hash": b2b(data).hex(),
        "labels": sorted(labels),
        "native": len(native),
        "plutus": [language for language, _ in plutus],
        "parts": b2b(b"".join(parts)).hex(),
    }


def main():
    directories = dict(arg.split("=", 1) for arg in sys.argv[1:])
    samples = []
    for name, (network, chunk, slot, index) in CHAIN.items():
        path = HERE / f"{name}.cbor"
        if network in directories:
            block = txseq.chunk_block(Path(directories[network]), chunk, slot)
            txseq.keep(path, cut(block, index))
        source = f"public {network} chain, ImmutableDB chunk {chunk:05}, slot {slot}, transaction {index}"
        samples.append((name, source))
    for name, (file, index) in CARDANO.items():
        url = f"{PALLAS}/test_data/{file}.block"
        with urllib.request.urlopen(url, timeout=60) as response:
            block = bytes.fromhex(response.read().decode().strip())
        txseq.keep(HERE / f"{name}.cbor", cut(block, index))
        samples.append((name, f"{url}, transaction {index}"))

    missing = [name for name, _ in samples if not (HERE / f"{name}.cbor").exists()]
    if missing:
        print("not written, facts.json not checked:", " ".join(missing))
        return
    lines = ",\n".join(
        "    " + json.dumps({"name": name, "source": source, **facts((HERE / f"{name}.cbor").read_bytes())})
        for name, source in samples
    )
    txseq.keep(HERE / "facts.json", f'{{"samples": [\n{lines}\n]}}\n'.encode())


if __name__ == "__main__":
    main()
