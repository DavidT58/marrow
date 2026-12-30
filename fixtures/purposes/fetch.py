#!/usr/bin/env python3
"""Rebuild the transaction samples from the public Vector ImmutableDB chunks.

    python3 fixtures/purposes/fetch.py <mainnet immutable dir> <testnet immutable dir>

Each `<name>.cbor` is the CBOR array [body, witness set, spent outputs, reference outputs]: the
items exactly as the chain writes them, the outputs those of the spending inputs, in ledger order,
and of the reference inputs. Each `<name>.json` records the block, the transaction id, the script
requirements of the body and the Plutus runs that they give, read here without the Blood package.
A file that exists must already hold what is read here.
"""
import binascii
import hashlib
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent

# name: (network, (chunk, slot, transaction))
SAMPLES = {
    "vector-testnet-babbage-v1": ("testnet", (585, 12652568, 0)),
    "vector-testnet-babbage-v2-refinput": ("testnet", (135, 2921118, 0)),
    "vector-testnet-conway-native-spend": ("testnet", (1876, 40523535, 0)),
    "vector-testnet-conway-withdrawal": ("testnet", (988, 21360469, 0)),
    "vector-testnet-conway-spentref": ("testnet", (983, 21242518, 0)),
    "vector-testnet-conway-nodatum": ("testnet", (2082, 44982918, 0)),
    "vector-mainnet-conway-refinput": ("mainnet", (1793, 38733330, 0)),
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
    pending = [1]  # items left per open container, None for an indefinite one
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


def items(b):
    """The items of the array, or the keys and values of the map, `b` (a tag is skipped)."""
    major, value, at = head(b, 0)
    if major == 6:
        major, value, at = head(b, at)
    count = None if value is None else value * (2 if major == 5 else 1)
    found = []
    while b[at] != 0xFF if count is None else len(found) < count:
        end = skip(b, at)
        found.append(b[at:end])
        at = end
    return found


def fields(b):
    pairs = items(b)
    return {head(k, 0)[1]: v for k, v in zip(pairs[::2], pairs[1::2])}


def uint(b):
    major, value, _ = head(b, 0)
    assert major == 0
    return value


def string(b):
    major, value, at = head(b, 0)
    if major == 6:
        return string(b[at:])
    assert major in (2, 3) and value is not None
    return b[at:at + value]


def b2b(data, size=32):
    return hashlib.blake2b(data, digest_size=size).digest()


def blocks(directory, chunk):
    """Each Shelley to Conway block of a chunk, checked against the secondary index."""
    rows = list(struct.iter_unpack(">QHHI32sQ", (directory / f"{chunk:05}.secondary").read_bytes()))
    data = (directory / f"{chunk:05}.chunk").read_bytes()
    for i, (offset, header_offset, header_size, crc, header_hash, slot) in enumerate(rows):
        block = data[offset:rows[i + 1][0] if i + 1 < len(rows) else len(data)]
        if block[1] < 2:
            continue
        assert binascii.crc32(block) == crc, "chunk checksum"
        header = block[header_offset:header_offset + header_size]
        assert b2b(header) == header_hash, "header hash"
        _, kind, at = head(block, 1)
        yield slot, kind, block[at:]


def transactions(kind, block):
    """(body, witness set, phase-2 valid) of each transaction of a block."""
    segments = items(block)
    invalid = {uint(i) for i in items(segments[4])} if kind >= 5 else set()
    bodies = items(segments[1])
    witnesses = items(segments[2])
    return [(b, w, i not in invalid) for i, (b, w) in enumerate(zip(bodies, witnesses))]


def inputs(listed):
    return [(string(items(i)[0]), uint(items(i)[1])) for i in items(listed)]


def made(body, valid):
    """The outputs that a transaction adds: of an invalid one, only its collateral return."""
    f = fields(body)
    listed = items(f[1])
    if valid:
        return dict(enumerate(listed))
    return {len(listed): f[16]} if 16 in f else {}


def address(output):
    return string(fields(output)[0] if output[0] >> 5 == 5 else items(output)[0])


def reference_script(output):
    if output[0] >> 5 != 5 or 3 not in fields(output):
        return None
    language, script = items(string(fields(output)[3]))
    return uint(language), script if uint(language) == 0 else string(script)


def output_datum(output):
    """("hash", digest), ("inline", item) or None."""
    if output[0] >> 5 == 5:
        option = fields(output).get(2)
        if option is None:
            return None
        tag, value = items(option)
        return ("hash", string(value)) if uint(tag) == 0 else ("inline", string(value))
    parts = items(output)
    return ("hash", string(parts[2])) if len(parts) == 3 else None


def certificate_script(kind, certificate):
    parts = items(certificate)
    scripted = (1, 2) if kind < 7 else (1, 2, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18)
    if uint(parts[0]) not in scripted:
        return None
    credential, hashed = items(parts[1])
    return string(hashed) if uint(credential) == 1 else None


def requirements(kind, body, spent):
    """(purpose, index, script hash, spent output position) of the body, in ledger order."""
    f = fields(body)
    needed = []
    for i, output in enumerate(spent):
        a = address(output)
        if a[0] >> 4 in (1, 3, 5, 7):
            needed.append((0, i, a[1:29], i))
    if 9 in f:
        policies = sorted(string(k) for k in items(f[9])[::2])
        needed += [(1, i, p, None) for i, p in enumerate(policies)]
    if 4 in f:
        first = {}
        for i, certificate in enumerate(items(f[4])):
            hashed = certificate_script(kind, certificate)
            if hashed:
                index = first.setdefault(certificate, i) if kind < 7 else i
                needed.append((2, index, hashed, None))
    if 5 in f:
        # Ledger order of reward accounts: network, then a script credential before a key one.
        accounts = sorted((string(k) for k in items(f[5])[::2]),
                          key=lambda a: (a[0] & 0x0F, 0 if a[0] & 0x10 else 1, a[1:]))
        needed += [(3, i, a[1:29], None) for i, a in enumerate(accounts) if a[0] & 0x10]
    assert not ({19, 20} & set(f)), "votes and proposals are not in the samples"
    return needed


def redeemers(witnesses):
    w = fields(witnesses)
    if 5 not in w:
        return {}
    found = {}
    if w[5][0] >> 5 == 5:
        listed = items(w[5])
        for key, value in zip(listed[::2], listed[1::2]):
            tag, index = items(key)
            data, units = items(value)
            found[(uint(tag), uint(index))] = (data, items(units))
    else:
        for entry in items(w[5]):
            tag, index, data, units = items(entry)
            found[(uint(tag), uint(index))] = (data, items(units))
    return found


def facts_of(kind, body, witnesses, spent, referenced):
    w = fields(witnesses)
    scripts = {}
    for key, language in ((1, 0), (3, 1), (6, 2), (7, 3)):
        for raw in items(w[key]) if key in w else []:
            raw = raw if language == 0 else string(raw)
            scripts[b2b(bytes([language]) + raw, 28)] = (language, raw)
    for output in spent + referenced:
        found = reference_script(output)
        if found:
            scripts.setdefault(b2b(bytes([found[0]]) + found[1], 28), found)
    data = {b2b(d): d for d in (items(w[4]) if 4 in w else [])}

    needed = requirements(kind, body, spent)
    pointers = redeemers(witnesses)
    runs = []
    for purpose, index, hashed, position in needed:
        language, _ = scripts[hashed]
        if language == 0:
            continue
        redeemer, (memory, steps) = pointers.pop((purpose, index))
        datum = None
        if purpose == 0 and output_datum(spent[position]):
            form, value = output_datum(spent[position])
            datum = b2b(value) if form == "inline" else (value if value in data else None)
        runs.append({
            "purpose": purpose,
            "index": index,
            "language": language,
            "hash": hashed.hex(),
            "datum": datum.hex() if datum else None,
            "redeemer": redeemer.hex(),
            "memory": uint(memory),
            "steps": uint(steps),
        })
    assert not pointers, "a redeemer has no script"
    return {
        "requirements": [
            {"purpose": p, "index": i, "hash": h.hex(), "spent": s} for p, i, h, s in needed
        ],
        "runs": runs,
    }


def target(directory, place):
    chunk, slot, index = place
    for found, kind, block in blocks(directory, chunk):
        if found == slot:
            body, witnesses, valid = transactions(kind, block)[index]
            assert valid, "not a valid transaction"
            return kind, body, witnesses
    raise SystemExit(f"slot {slot} is not in chunk {chunk}")


def spent_and_referenced(body):
    f = fields(body)
    return sorted(inputs(f[0])), inputs(f[18]) if 18 in f else []


def produced(directory, last_chunk, wanted):
    """The outputs of the transactions `wanted`, from a scan of the chain."""
    outputs = {}
    for chunk in range(last_chunk + 1):
        for _, kind, block in blocks(directory, chunk):
            for body, _, valid in transactions(kind, block):
                txid = b2b(body)
                if txid in wanted:
                    outputs.update({(txid, i): o for i, o in made(body, valid).items()})
    return outputs


def array(parts):
    assert len(parts) < 24
    return bytes([0x80 + len(parts)]) + b"".join(parts)


def keep(path, content):
    if not path.exists():
        path.write_bytes(content)
    elif path.read_bytes() != content:
        raise SystemExit(f"{path.name} differs from its source")


def main():
    directories = {"mainnet": Path(sys.argv[1]), "testnet": Path(sys.argv[2])}
    for network, directory in directories.items():
        targets = {name: (place, target(directory, place))
                   for name, (found, place) in SAMPLES.items() if found == network}
        wanted = {txid for _, (_, body, _) in targets.values()
                  for listed in spent_and_referenced(body) for txid, _ in listed}
        outputs = produced(directory, max(place[0] for place, _ in targets.values()), wanted)
        for name, ((chunk, slot, index), (kind, body, witnesses)) in targets.items():
            spending, reading = spent_and_referenced(body)
            spent = [outputs[i] for i in spending]
            referenced = [outputs[i] for i in reading]
            facts = {
                "kind": kind,
                "network": f"Vector {network}",
                "chunk": chunk,
                "slot": slot,
                "index": index,
                "tx_id": b2b(body).hex(),
                **facts_of(kind, body, witnesses, spent, referenced),
            }
            keep(HERE / f"{name}.cbor", array([body, witnesses, array(spent), array(referenced)]))
            keep(HERE / f"{name}.json", (json.dumps(facts, indent=2) + "\n").encode())


if __name__ == "__main__":
    main()
