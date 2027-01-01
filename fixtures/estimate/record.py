#!/usr/bin/env python3
"""Record what stock tools answer for the script costs of real transactions.

    python3 fixtures/estimate/record.py --network NAME --immutable DIR [CASE...]

NAME is vector-mainnet, vector-testnet or prime-testnet. DIR is the closed ImmutableDB of that
network (only read). Run from the repository root on a build host; the pinned Ogmios is fetched
once into $MARROW_CACHE (6.14.0, and 7.0.0 for the cases of OGMIOS_7), the node and cardano-cli
are those of tools/reference.

Each case of CASES is a transaction of the chain at (chunk, slot, index), as the chain wrote it
or with the listed changes (a derived transaction, named as such in its record). For each block
with a case, in slot order, the stock node of the network (tools/reference) serves the chain up
to the block before it, so that the inputs of the transaction are unspent and the parameters and
era history are those of the block. One node database grows from block to block; the first replay
starts from the newest earlier snapshot of the reference cache, if any. At each tip the script
asks, in a private network namespace of the node:

    ogmios evaluateTransaction
    cardano-cli conway transaction calculate-plutus-script-cost online    (not for Prime)
    cardano-cli conway transaction calculate-plutus-script-cost offline, with changed limits

It writes fixtures/estimate/CASE.json: the transaction and the outputs that it spends and reads,
exactly as the chain holds them, the protocol parameters and era history that price it, and the
answers of the stock tools. Nothing is computed by Marrow. Of a CLI refusal it keeps the reason,
not the printed context and program. A record that exists is replaced only
if its transaction, outputs and conditions are unchanged; the answers must then be equal.
"""
import argparse
import ctypes
import hashlib
import importlib.util
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


chain = load("purposes_fetch", ROOT / "fixtures/purposes/fetch.py")
reference = load("reference", ROOT / "tools/reference/reference.py")

OGMIOS = {release: (f"https://github.com/CardanoSolutions/ogmios/releases/download/v{release}/"
                    f"ogmios-v{release}-x86_64-linux.zip", digest) for release, digest in (
    ("6.14.0", "63633ac44a2e284885e08e6ce0d8012696739e057d0a1fd7383d3d750c5d2027"),
    ("7.0.0", "a4d07112dbbacf9a302970b6f6f7d35aa06c9a9edf013dff5547f6a7afee295e"))}
# The cases whose error texts only Ogmios 7.0.0 gives as Marrow does; 6.14.0 answers the others.
OGMIOS_7 = {"derived-failing-scripts"}

ENTRY = 56  # bytes of one entry of a secondary index
# The network argument of cardano-cli, and whether the cli of the network's node release has the
# cost command and the era history query: cardano-cli 10.1.1 of node 10.1.4 (Prime) has neither.
NETWORKS = {
    "vector-mainnet": (["--mainnet"], True),
    "vector-testnet": (["--mainnet"], True),
    "prime-testnet": (["--testnet-magic", "3311"], False),
}


def blake2b(data, size=32):
    return hashlib.blake2b(data, digest_size=size).digest()


# ---------------------------------------------------------------------------------------------
# CBOR writing, to derive transactions. Unchanged items keep their bytes.

def head(major, value):
    if value < 24:
        return bytes([major << 5 | value])
    size = next(size for size in (1, 2, 4, 8) if value < 1 << 8 * size)
    return bytes([major << 5 | 23 + size.bit_length()]) + value.to_bytes(size, "big")


def uint(value):
    return head(0, value)


def bstr(value):
    return head(2, len(value)) + value


def array(parts):
    return head(4, len(parts)) + b"".join(parts)


def mapping(pairs):
    return head(5, len(pairs)) + b"".join(k + v for k, v in pairs)


def pairs_of(raw):
    listed = chain.items(raw)
    return [list(pair) for pair in zip(listed[::2], listed[1::2])]


def listed(raw):
    """The tag prefix (a Conway set) and the elements of a list."""
    if raw is None:
        return b"", []
    prefix = raw[:3] if raw[:3] == b"\xd9\x01\x02" else b""
    return prefix, chain.items(raw[len(prefix):])


def field(pairs, key, value=None):
    """The value of the integer key, or set it."""
    for pair in pairs:
        if chain.uint(pair[0]) == key:
            if value is not None:
                pair[1] = value
            return pair[1]
    if value is not None:
        pairs.append([uint(key), value])
    return value


def append(pairs, key, item):
    prefix, items = listed(field(pairs, key))
    field(pairs, key, prefix + array(items + [item]))


def redeemers_of(raw):
    """[purpose, index, data, units] of each redeemer, and whether the field is a map."""
    if raw is None:
        return [], True
    if raw[0] >> 5 == 5:
        entries = []
        for key, value in pairs_of(raw):
            tag, index = chain.items(key)
            data, units = chain.items(value)
            entries.append([chain.uint(tag), chain.uint(index), data, units])
        return entries, True
    entries = []
    for entry in chain.items(raw):
        tag, index, data, units = chain.items(entry)
        entries.append([chain.uint(tag), chain.uint(index), data, units])
    return entries, False


def put_redeemers(entries, as_map):
    if as_map:
        return mapping([(array([uint(t), uint(i)]), array([d, u])) for t, i, d, u in entries])
    return array([array([uint(t), uint(i), d, u]) for t, i, d, u in entries])


# ---------------------------------------------------------------------------------------------
# The changes of derived transactions.

def change(body, witnesses, op, *args):
    """`body` and `witnesses` are lists of [key, value] pairs."""
    if op in ("set-redeemer", "set-units", "add-redeemer", "drop-redeemer"):
        entries, as_map = redeemers_of(field(witnesses, 5))
        if op == "add-redeemer":
            purpose, index, data, memory, steps = args
            entries.append([purpose, index, bytes.fromhex(data), array([uint(memory), uint(steps)])])
        else:
            purpose, index = args[:2]
            at = next(n for n, e in enumerate(entries) if (e[0], e[1]) == (purpose, index))
            if op == "set-redeemer":
                entries[at][2] = bytes.fromhex(args[2])
            elif op == "set-units":
                entries[at][3] = array([uint(args[2]), uint(args[3])])
            else:
                del entries[at]
        field(witnesses, 5, put_redeemers(entries, as_map))
    elif op == "drop-datum":
        wanted = bytes.fromhex(args[0])
        prefix, data = listed(field(witnesses, 4))
        kept = [d for d in data if not blake2b(d).startswith(wanted)]
        assert len(kept) == len(data) - 1, "no such datum"
        field(witnesses, 4, prefix + array(kept))
    elif op == "add-script":
        language, script = args
        append(witnesses, {1: 3, 2: 6, 3: 7}[language], bstr(bytes.fromhex(script)))
    elif op == "append":
        key, item = args
        append(body, key, bytes.fromhex(item))
    elif op == "add-vote":
        voter, action, procedure = (bytes.fromhex(a) for a in args)
        raw = field(body, 19)
        voters = pairs_of(raw) if raw else []
        voters.append([voter, mapping([(action, procedure)])])
        field(body, 19, mapping(voters))
    elif op == "add-mint":
        policy, name = bytes.fromhex(args[0]), bytes.fromhex(args[1])
        raw = field(body, 9)
        minted = pairs_of(raw) if raw else []
        minted.append([bstr(policy), mapping([(bstr(name), uint(1))])])
        field(body, 9, mapping(minted))
    elif op == "add-input":
        key, txid, index = args
        append(body, key, array([bstr(bytes.fromhex(txid)), uint(index)]))
    elif op == "set-field":
        key, value = args
        field(body, key, bytes.fromhex(value))
    else:
        raise SystemExit(f"unknown change {op}")


def apply_changes(body, witnesses, changes):
    body_pairs, witness_pairs = pairs_of(body), pairs_of(witnesses)
    for step in changes:
        change(body_pairs, witness_pairs, *step)
    return mapping(body_pairs), mapping(witness_pairs)


# ---------------------------------------------------------------------------------------------
# A probe script for the purposes that no chain transaction has: Plutus V3
# `(lam ctx [(lam x (con unit ())) [(builtin serialiseData) ctx]])`. Its cost is linear in the
# size of the script context, so the context must have the size that the ledger builds.

def flat(bits):
    bits += "0" * (7 - len(bits) % 8) + "1"  # the filler ends at a byte boundary
    return bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8))


def probe():
    lam, app, con, builtin, var = "0010", "0011", "0100", "0111", "0000"
    unit = "1" + "0011" + "0"  # the type list [unit]; a unit has no value bits
    term = lam + app + lam + con + unit + app + builtin + format(51, "07b") + var + "00000001"
    return bstr(bytes([1, 1, 0]) + flat(term))


PROBE = probe()
PROBE_HASH = blake2b(b"\x03" + PROBE, 28)
ALWAYS = bstr(bytes([1, 1, 0]) + flat("0010" + "0100" + "1" + "0011" + "0"))
assert ALWAYS.hex() == "450101002499", "FLAT writer"

SCRIPT_CREDENTIAL = array([uint(1), bstr(PROBE_HASH)])
KEY_HASH = bytes(28)
# Two certificates, so that the script one is at pointer 1.
GOVERNANCE = [
    ("add-script", 3, PROBE.hex()),
    ("append", 4, array([uint(0), array([uint(0), bstr(KEY_HASH)])]).hex()),
    ("append", 4, array([uint(1), SCRIPT_CREDENTIAL]).hex()),
    # Committee voters come before DReps: the DRep script voter is voter 1.
    ("add-vote", array([uint(0), bstr(KEY_HASH)]).hex(),
     array([bstr(bytes(32)), uint(0)]).hex(), array([uint(1), b"\xf6"]).hex()),
    ("add-vote", array([uint(3), bstr(PROBE_HASH)]).hex(),
     array([bstr(bytes(32)), uint(0)]).hex(), array([uint(1), b"\xf6"]).hex()),
    # An InfoAction, then a parameter change with the probe as guardrails script.
    ("append", 20, array([uint(1000), bstr(b"\xe1" + KEY_HASH), array([uint(6)]),
                          array([head(3, 0), bstr(bytes(32))])]).hex()),
    ("append", 20, array([uint(1000), bstr(b"\xe1" + KEY_HASH),
                          array([uint(0), b"\xf6", mapping([(uint(0), uint(44))]), bstr(PROBE_HASH)]),
                          array([head(3, 0), bstr(bytes(32))])]).hex()),
    ("add-redeemer", 2, 1, "d87980", 1, 1),
    ("add-redeemer", 4, 1, "d87980", 1, 1),
    ("add-redeemer", 5, 1, "d87980", 1, 1),
]

# A V1 script that accepts anything and the probe as a V2 script, both for the redeemer and the
# context of a mint: V1 cannot see the inline datum that the transaction spends, V2 can.
ALWAYS_V1 = bstr(bytes([1, 0, 0]) + flat("0010" + "0010" + "0100" + "1" + "0011" + "0"))
PROBE_V2 = bstr(bytes([1, 0, 0]) + flat(
    "0010" + "0010" + "0011" + "0010" + "0100" + "1" + "0011" + "0" + "0011" + "0111"
    + format(51, "07b") + "0000" + "00000001"))
ALWAYS_V1_HASH = blake2b(b"\x01" + ALWAYS_V1, 28)
PROBE_V2_HASH = blake2b(b"\x02" + PROBE_V2, 28)
MINT_INDEX = {h: i for i, h in enumerate(sorted([ALWAYS_V1_HASH, PROBE_V2_HASH]))}
MIXED = [
    ("add-script", 1, ALWAYS_V1.hex()),
    ("add-script", 2, PROBE_V2.hex()),
    ("add-mint", ALWAYS_V1_HASH.hex(), "61"),
    ("add-mint", PROBE_V2_HASH.hex(), "61"),
    ("add-redeemer", 1, MINT_INDEX[ALWAYS_V1_HASH], "d87980", 1, 1),
    ("add-redeemer", 1, MINT_INDEX[PROBE_V2_HASH], "d87980", 1, 1),
]


# ---------------------------------------------------------------------------------------------
# Plutus V3 scripts that fail, each with another form of error text. A mint of each runs them.

def natural(value):
    """A FLAT natural: groups of 7 bits, the lowest first, each but the last with the top bit."""
    groups = [value & 0x7f]
    while value := value >> 7:
        groups.append(value & 0x7f)
    return "".join("1" + format(group, "07b") for group in groups[:-1]) + format(groups[-1], "08b")


def encode(bits, term):
    """`bits` followed by the FLAT bits of `term`, a (kind, part...) tuple."""
    kind, *parts = term
    if kind == "var":  # a de Bruijn index
        return bits + "0000" + natural(parts[0])
    if kind in ("delay", "lam", "force"):
        return encode(bits + {"delay": "0001", "lam": "0010", "force": "0101"}[kind], parts[0])
    if kind == "app":
        return encode(encode(bits + "0011", parts[0]), parts[1])
    if kind == "error":
        return bits + "0110"
    if kind == "builtin":
        return bits + "0111" + format(parts[0], "07b")
    if kind == "integer":  # a constant of type [integer], zigzag
        return bits + "0100" + "1" + "0000" + "0" + natural(2 * parts[0])
    assert kind == "string"  # a constant of type [string]: bytes that start at a byte boundary
    bits += "0100" + "1" + "0010" + "0"
    text = parts[0].encode()
    return (bits + "0" * (7 - len(bits) % 8) + "1"
            + "".join(format(byte, "08b") for byte in (len(text), *text, 0)))


def logged(message, then):
    """`force (trace message (delay then))`, which logs before `then` runs."""
    return ("force", ("app", ("app", ("force", ("builtin", 28)), ("string", message)),
                      ("delay", then)))


# `\x -> x x`, which applied to itself runs until the budget ends.
SELF = ("lam", ("app", ("var", 1), ("var", 1)))


def script(body, version=(1, 1, 0)):
    """A script of Plutus V3: the term `\\context -> body` as its CBOR byte string."""
    return bstr(bytes(version) + flat(encode("", ("lam", body))))


FAILING = [
    script(logged("first", logged('a "quoted"\nsecond', ("error",)))),
    script(logged("loop", ("app", SELF, SELF))),
    script(logged("divide", ("app", ("app", ("builtin", 3), ("integer", 1)), ("integer", 0)))),
    script(("integer", 1)),  # a V3 script returns unit
    # Scripts that the ledger cannot read or run: a byte after the CBOR byte string, no CBOR byte
    # string, a byte string that ends early, a Plutus Core version 2.0.0 and a free variable. (The
    # text of FLAT that does not decode holds heap addresses of Ogmios, so no record has one.)
    ALWAYS + b"\x00",
    b"\x01\x01\x00",
    b"\x44\x01\x01",
    script(("integer", 1), (2, 0, 0)),
    script(("var", 2)),
]
FAILING_HASHES = [blake2b(b"\x03" + code, 28) for code in FAILING]
FAILURES = [("add-script", 3, code.hex()) for code in FAILING]
for index, policy in enumerate(sorted(FAILING_HASHES)):
    FAILURES += [("add-mint", policy.hex(), "61"), ("add-redeemer", 1, index, "d87980", 1, 1)]

# name: (network, (chunk, slot, index), changes, offline variants)
CASES = {
    "vector-testnet-babbage-v1": ("vector-testnet", (585, 12652568, 0), [], []),
    "vector-testnet-babbage-v2-refscript": ("vector-testnet", (135, 2921118, 0), [], []),
    "vector-testnet-conway-v3-spentref": ("vector-testnet", (983, 21242518, 0), [], []),
    "vector-testnet-conway-v3-withdrawal": ("vector-testnet", (988, 21360469, 0), [], [
        ("limit-between", {"maxTxExecutionUnits": {"memory": 100000, "steps": 10000000000}}),
        ("no-v3-model", {"costModels": {"PlutusV3": None}}),
    ]),
    "vector-testnet-conway-v3-sixteen": ("vector-testnet", (2082, 44982918, 0), [], []),
    "vector-testnet-conway-v2": ("vector-testnet", (1014, 21907065, 0), [], []),
    "vector-testnet-conway-v2-refscript": ("vector-testnet", (1876, 40523535, 0), [], []),
    "vector-mainnet-babbage-v1": ("vector-mainnet", (640, 13827498, 0), [], []),
    "vector-mainnet-conway-v3-refinput": ("vector-mainnet", (1793, 38733330, 0), [], []),
    "vector-mainnet-conway-v3-withdrawal": ("vector-mainnet", (1723, 37236519, 0), [], []),
    "prime-testnet-babbage-v2-spend": ("prime-testnet", (481, 10399047, 0), [], []),
    "prime-testnet-babbage-v2-mint": ("prime-testnet", (2006, 43344775, 0), [], []),
    # Derived transactions.
    "derived-governance": ("vector-mainnet", (1793, 38733330, 0), GOVERNANCE, []),
    "derived-bad-redeemer": ("vector-testnet", (988, 21360469, 0), [("set-redeemer", 0, 0, "00")], []),
    "derived-units-too-small": ("vector-mainnet", (1793, 38733330, 0), [("set-units", 0, 0, 1, 1)], []),
    "derived-extra-redeemer": ("vector-testnet", (988, 21360469, 0),
                               [("add-redeemer", 0, 1, "d87980", 1, 1)], []),
    "derived-native-redeemer": ("vector-testnet", (1876, 40523535, 0),
                                [("add-redeemer", 0, 0, "d87980", 1, 1)], []),
    "derived-missing-redeemer": ("vector-testnet", (585, 12652568, 0), [("drop-redeemer", 0, 1)], []),
    "derived-missing-datum": ("vector-testnet", (585, 12652568, 0), [("drop-datum", "f1d4569525a93a90")], []),
    # The collateral output, which the transaction also spends, read as a reference input.
    "derived-v1-reference-input": ("vector-testnet", (585, 12652568, 0), [
        ("add-input", 18, "129ce7cde20295a78fcb28206dee53d4c0c7f97ef8340819e69b4365348911df", 0)], []),
    "derived-past-horizon": ("vector-testnet", (983, 21242518, 0),
                             [("set-field", 3, uint(10**12).hex())], []),
    "derived-prime-extra-redeemer": ("prime-testnet", (2006, 43344775, 0),
                                     [("add-redeemer", 0, 5, "d87980", 1, 1)], []),
    "derived-prime-mint-bytes": ("prime-testnet", (2006, 43344775, 0),
                                 [("set-redeemer", 1, 0, "4100")], []),
    "derived-mixed-languages": ("vector-testnet", (983, 21242518, 0), MIXED, []),
    "derived-failing-scripts": ("vector-testnet", (983, 21242518, 0), FAILURES, []),
    # An input that no transaction made: before the script input, it takes its pointer; after
    # it, or as a reference input, the script keeps the pointer but has no context.
    "derived-unknown-input": ("vector-mainnet", (1793, 38733330, 0),
                              [("add-input", 0, "11" * 32, 7)], []),
    "derived-unknown-input-after": ("vector-testnet", (983, 21242518, 0),
                                    [("add-input", 0, "ff" * 32, 0)], []),
    "derived-unknown-reference-input": ("vector-testnet", (983, 21242518, 0),
                                        [("add-input", 18, "11" * 32, 0)], []),
}


# ---------------------------------------------------------------------------------------------
# The chain.

def entries(immutable, chunk):
    data = (immutable / f"{chunk:05}.secondary").read_bytes()
    return [(int.from_bytes(data[i:i + 8], "big"), data[i + 16:i + 48],
             int.from_bytes(data[i + 48:i + 56], "big")) for i in range(0, len(data), ENTRY)]


def read_block(immutable, chunk, slot):
    """(position in the chunk, kind, block) of the block at `slot`."""
    rows = entries(immutable, chunk)
    data = (immutable / f"{chunk:05}.chunk").read_bytes()
    for i, (offset, header_hash, value) in enumerate(rows):
        if value == slot and data[offset + 1] >= 2:
            block = data[offset:rows[i + 1][0] if i + 1 < len(rows) else len(data)]
            _, kind, at = chain.head(block, 1)
            return i, kind, block[at:]
    raise SystemExit(f"no block at slot {slot} in chunk {chunk}")


def transaction(immutable, place):
    """(position of the block, kind, body, witnesses, auxiliary or None, valid)."""
    chunk, slot, index = place
    position, kind, block = read_block(immutable, chunk, slot)
    segments = chain.items(block)
    body, witnesses, valid = chain.transactions(kind, block)[index]
    auxiliary = chain.fields(segments[3]).get(index)
    return position, kind, body, witnesses, auxiliary, valid


def inputs_of(body):
    f = chain.fields(body)
    return sorted(set(chain.inputs(f[0]))), sorted(set(chain.inputs(f[18]))) if 18 in f else []


def resolve(immutable, wanted, last_chunk):
    """{input: (kind, output)} from the transactions that made them."""
    found = {}
    for chunk in range(last_chunk + 1):
        for _, kind, block in chain.blocks(immutable, chunk):
            for body, _, valid in chain.transactions(kind, block):
                txid = blake2b(body)
                for index, output in chain.made(body, valid).items():
                    if (txid, index) in wanted:
                        found[(txid, index)] = (kind, output)
        if len(found) == len(wanted):
            break
    return found


def prefix(source, chunk, position, target):
    """An ImmutableDB that ends before block `position` of chunk `chunk`: its chunk count
    and tip (slot, hash)."""
    target.mkdir(parents=True)
    whole = chunk if position else chunk
    for number in range(whole):
        for suffix in ("chunk", "primary", "secondary"):
            name = f"{number:05}.{suffix}"
            os.symlink((source / name).resolve(), target / name)
    if not position:
        previous = entries(source, chunk - 1)
        return chunk, (previous[-1][2], previous[-1][1])
    name = f"{chunk:05}"
    secondary = (source / f"{name}.secondary").read_bytes()
    end = int.from_bytes(secondary[position * ENTRY:position * ENTRY + 8], "big")
    (target / f"{name}.secondary").write_bytes(secondary[:position * ENTRY])
    with open(source / f"{name}.chunk", "rb") as stream:
        (target / f"{name}.chunk").write_bytes(stream.read(end))
    # After its version byte the primary index holds the secondary offset of each relative slot.
    primary = (source / f"{name}.primary").read_bytes()
    keep = 1
    while int.from_bytes(primary[keep:keep + 4], "big") != position * ENTRY:
        keep += 4
    (target / f"{name}.primary").write_bytes(primary[:keep + 4])
    rows = entries(target, chunk)
    return chunk + 1, (rows[-1][2], rows[-1][1])


# ---------------------------------------------------------------------------------------------
# At the tip, inside the private network of the reference.

def excerpt(error):
    """A failed script makes the CLI print its whole context and program: keep the reason."""
    arguments = error.find("\nScript arguments:")
    if arguments < 0:
        return error
    reason = error.find("\nScript evaluation error:", arguments)
    logs = error.find("\nScript execution logs:", reason)
    return error[:arguments] + (error[reason:logs] if 0 <= reason < logs else "")


def run_cli(cli, args, out=None):
    done = subprocess.run([cli, *args], capture_output=True, text=True, timeout=600)
    result = {"exit": done.returncode}
    if done.returncode:
        result["error"] = excerpt(done.stderr.strip())
    elif out:
        result["answer"] = json.loads(Path(out).read_text())
    return result


def fetch_ogmios(release):
    url, digest = OGMIOS[release]
    root = Path(os.environ.get("MARROW_CACHE") or Path.home() / ".cache/marrow/m0")
    folder = root / "reference" / f"ogmios-{release}-{digest[:8]}"
    binary = folder / "bin/ogmios"
    if not binary.is_file():
        folder.mkdir(parents=True, exist_ok=True)
        archive = reference.pinned(url, digest, folder / "ogmios.zip", folder / "ogmios.zip")
        with zipfile.ZipFile(archive) as z:
            z.extract("bin/ogmios", folder)
        binary.chmod(0o755)
    return binary


class Ogmios:
    def __init__(self, binary, work, node):
        self.log = open(work / "ogmios.log", "wb")
        self.process = subprocess.Popen(
            [binary, "--node-socket", node.socket, "--node-config", node.config,
             "--host", "127.0.0.1", "--port", "1337"],
            stdout=self.log, stderr=subprocess.STDOUT)
        deadline = time.monotonic() + 120
        while True:
            try:
                with urllib.request.urlopen("http://127.0.0.1:1337/health", timeout=5) as reply:
                    if json.load(reply)["connectionStatus"] == "connected":
                        break
            except (OSError, ValueError, KeyError):
                pass
            if self.process.poll() is not None or time.monotonic() > deadline:
                raise SystemExit("ogmios did not connect: " + (work / "ogmios.log").read_text()[-4000:])
            time.sleep(0.5)

    def call(self, method, params=None):
        request = {"jsonrpc": "2.0", "method": method, "id": None}
        if params is not None:
            request["params"] = params
        query = urllib.request.Request("http://127.0.0.1:1337/", data=json.dumps(request).encode(),
                                       headers={"content-type": "application/json"})
        try:
            with urllib.request.urlopen(query, timeout=600) as reply:
                return json.load(reply)
        except urllib.error.HTTPError as error:
            return json.load(error)

    def stop(self):
        self.process.terminate()
        self.process.wait(timeout=30)
        self.log.close()


def at_tip(node, spec, block, work):
    """What the stock tools answer for the cases of `block` at its tip."""
    net, cli = spec["net"], node.cli
    socket = ["--socket-path", node.socket]
    answers = {"cases": {}}
    queries = [("parameters", "protocol-parameters")]
    if spec["cli-cost"]:  # the era history file of the offline command
        queries.append(("era-history", "era-history"))
    for name, query in queries:
        out = work / f"{name}.json"
        done = run_cli(cli, ["query", query, *net, *socket, "--out-file", str(out)], out)
        if done["exit"]:
            raise SystemExit(f"{query}: {done['error']}")
        answers[name] = done["answer"]
    ogmios = Ogmios(block["ogmios"], work, node)
    try:
        answers["ogmios-version"] = subprocess.run(
            [block["ogmios"], "--version"], capture_output=True, text=True, check=True).stdout.strip()
        answers["cli-version"] = subprocess.run(
            [cli, "--version"], capture_output=True, text=True, check=True).stdout.splitlines()[0]
        answers["eras"] = ogmios.call("queryLedgerState/eraSummaries")["result"]
        answers["start"] = ogmios.call("queryNetwork/startTime")["result"]
        for name, case in block["cases"].items():
            tx = work / f"{name}.tx"
            tx.write_text(json.dumps({"type": f"Witnessed Tx {case['era']}Era", "description": "",
                                      "cborHex": case["record"]["tx"]}))
            found = {"ogmios": ogmios.call("evaluateTransaction",
                                           {"transaction": {"cbor": case["record"]["tx"]}})}
            if spec["cli-cost"]:
                out = work / f"{name}.cost"
                found["cli"] = run_cli(cli, ["conway", "transaction", "calculate-plutus-script-cost",
                                             "online", *net, *socket, "--tx-file", str(tx),
                                             "--out-file", str(out)], out)
            if case["offline"]:
                utxo = work / f"{name}.utxo"
                query = ["query", "utxo", *net, *socket, "--output-json", "--out-file", str(utxo)]
                for ref in case["inputs"]:
                    query += ["--tx-in", ref]
                done = run_cli(cli, query)
                if done["exit"]:
                    raise SystemExit(f"query utxo: {done['error']}")
                for variant, changes in case["offline"]:
                    parameters = json.loads(json.dumps(answers["parameters"]))
                    for key, value in changes.items():
                        if key == "costModels":
                            for language, model in value.items():
                                if model is None:
                                    del parameters["costModels"][language]
                                else:
                                    parameters["costModels"][language] = model
                        else:
                            parameters[key] = value
                    pp = work / f"{name}-{variant}.pp"
                    pp.write_text(json.dumps(parameters))
                    out = work / f"{name}-{variant}.cost"
                    found[f"offline-{variant}"] = run_cli(
                        cli, ["conway", "transaction", "calculate-plutus-script-cost", "offline",
                              "--start-time-utc", answers["start"], "--era-history-file",
                              str(work / "era-history.json"), "--utxo-file", str(utxo),
                              "--protocol-params-file", str(pp), "--tx-file", str(tx),
                              "--out-file", str(out)], out)
            answers["cases"][name] = found
    finally:
        ogmios.stop()
    return answers


class Replay(reference.CardanoNode):
    """The stock node of tools/reference on one database that grows from tip to tip, so that each
    start replays only what its last ledger snapshot misses."""

    def __init__(self, *args):
        super().__init__(*args)
        # The run keeps its own snapshots: start() must not copy a cached one over them.
        self.cached, self.snapshot = self.snapshot, self.run / "no-cached-snapshot"

    def prepare(self, immutable):
        database = self.run / "db"
        self.immutable.mkdir(parents=True, exist_ok=True)
        for chunk in range(self.chunks):
            for suffix in ("chunk", "primary", "secondary"):
                name = f"{chunk:05}.{suffix}"
                source, target = immutable / name, self.immutable / name
                # A chunk only grows from one tip to the next.
                if not target.is_file() or target.stat().st_size != source.stat().st_size:
                    shutil.copyfile(source, target)
        (database / "protocolMagicId").write_text(str(self.magic))
        self.copy_config()
        self.config.write_text(reference.lab_config(self.config.read_text()))
        return database

    def save_snapshot(self):
        self.snapshot = self.cached  # for later runs, as reference.py leaves it
        super().save_snapshot()


def seed(root, tools, profile, database, slot):
    """Start the first replay from the newest snapshot of this node release and configuration up
    to `slot` that an earlier reference run left, if there is one."""
    name = (f"{profile['name']}-{profile['source']['commit'][:8]}-"
            f"{tools['node'].parent.name.rsplit('-', 1)[1]}-*")
    found = [taken for entry in (root / "reference/snapshots").glob(name)
             for taken in entry.iterdir() if taken.name.isdigit() and int(taken.name) <= slot]
    if found:
        newest = max(found, key=lambda taken: int(taken.name))
        reference.log(f"seed the replay with the snapshot at slot {newest.name}")
        (database / "ledger").mkdir(parents=True)
        copy = shutil.copytree if newest.is_dir() else shutil.copyfile
        copy(newest, database / "ledger" / newest.name)


def reference_inputs(network):
    root = Path(os.environ.get("MARROW_CACHE") or Path.home() / ".cache/marrow/m0").resolve()
    manifest = json.loads(reference.MANIFEST.read_bytes())
    profile = next(p for p in manifest["profiles"] if p["name"] == network)
    tools, files, _ = reference.inputs(root, manifest, "cardano-node", profile, None, 1)
    return root, profile, tools, files


def serve(spec_path):
    """Inside the private network namespace: one node, one tip after the other."""
    spec = json.loads(Path(spec_path).read_text())
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    # --keep-caps made the capabilities ambient for ip; the node and the tools get none.
    ctypes.CDLL(None).prctl(47, 4, 0, 0, 0)  # PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL
    root, profile, tools, files = reference_inputs(spec["network"])
    run = Path(tempfile.mkdtemp(prefix="run.", dir=root / "reference"))
    try:
        for number, block in enumerate(spec["blocks"]):
            tip = block["tip"]
            node = Replay(root, run, tools, 3001, profile, files, block["chunks"],
                          (tip["slot"], bytes.fromhex(tip["hash"])))
            if not number:
                seed(root, tools, profile, run / "db", tip["slot"])
            started = time.monotonic()
            try:
                local, _, _ = node.start(Path(block["immutable"]), 7200)
                reference.log(f"tip slot {local['slot']} block {local['block']} after "
                              f"{time.monotonic() - started:.0f} s")
                work = Path(block["work"])
                answers = at_tip(node, spec, block, work)
            except (reference.Failure, SystemExit):
                reference.log_tails(run, ["node.log"])
                raise
            finally:
                node.stop()
            for name, case in block["cases"].items():
                write_record(name, case["record"], answers, local["era"])
    finally:
        shutil.rmtree(run)


# ---------------------------------------------------------------------------------------------

def conditions(answers):
    parameters = answers["parameters"]
    return {
        "protocol_version": [parameters["protocolVersion"]["major"],
                             parameters["protocolVersion"]["minor"]],
        "cost_models": parameters["costModels"],
        "max_tx_units": [parameters["maxTxExecutionUnits"]["memory"],
                         parameters["maxTxExecutionUnits"]["steps"]],
        "system_start": answers["start"],
        "eras": answers["eras"],
    }


def write_record(name, partial, answers, tip_era):
    stock = {"ogmios_version": answers["ogmios-version"], "cli_version": answers["cli-version"],
             **answers["cases"][name]}
    out = {**partial, "tip": {**partial["tip"], "era": tip_era},
           "conditions": conditions(answers), "stock": stock}
    path = HERE / f"{name}.json"
    text = json.dumps(out, separators=(",", ":")) + "\n"
    if path.exists():
        old = json.loads(path.read_text())
        for key in ("tx", "utxo", "conditions"):
            if old[key] != out[key]:
                raise SystemExit(f"{name}: {key} differs from the record")
        if old["stock"] != out["stock"]:
            raise SystemExit(f"{name}: the stock answers differ from the record")
    path.write_text(text)
    print(f"recorded {name}", flush=True)


def record(network, immutable, names):
    extracted = {}
    for name in names:
        _, place, changes, offline = CASES[name]
        position, kind, body, witnesses, auxiliary, valid = transaction(immutable, place)
        changed_body, changed_witnesses = apply_changes(body, witnesses, changes) if changes \
            else (body, witnesses)
        spending, reading = inputs_of(changed_body)
        extracted[name] = {
            "place": place, "position": position, "kind": kind, "changes": changes,
            "offline": offline, "keys": spending + reading,
            "txid": blake2b(changed_body).hex(),
            "tx": (b"\x84" + changed_body + changed_witnesses + (b"\xf5" if valid else b"\xf4")
                   + (auxiliary or b"\xf6")).hex(),
        }
    wanted = {i for case in extracted.values() for i in case["keys"]}
    # A case that reads a made-up output asks for one that no transaction made.
    found = resolve(immutable, wanted, max(case["place"][0] for case in extracted.values()))
    with tempfile.TemporaryDirectory(prefix="estimate.") as temporary:
        net, cli_cost = NETWORKS[network]
        spec = {"network": network, "net": net, "cli-cost": cli_cost, "blocks": []}
        blocks = {}
        for name, case in extracted.items():
            chunk, slot, _ = case["place"]
            release = "7.0.0" if name in OGMIOS_7 else "6.14.0"
            blocks.setdefault((slot, chunk, case["position"], release), []).append(name)
        for (slot, chunk, position, release), cases in sorted(blocks.items()):
            work = Path(temporary) / f"{slot}-{release}"
            chunks, (tip_slot, tip_hash) = prefix(immutable, chunk, position, work / "immutable")
            block = {"chunks": chunks, "immutable": str(work / "immutable"), "work": str(work),
                     "ogmios": str(fetch_ogmios(release)),
                     "tip": {"slot": tip_slot, "hash": tip_hash.hex()}, "cases": {}}
            for name in cases:
                case = extracted[name]
                _, place, changes, _ = CASES[name]
                block["cases"][name] = {
                    "offline": case["offline"],
                    "era": {5: "Alonzo", 6: "Babbage", 7: "Conway"}[case["kind"]],
                    "inputs": [f"{t.hex()}#{i}" for t, i in case["keys"] if (t, i) in found],
                    "record": {
                        "network": network,
                        "chunk": place[0], "slot": place[1], "index": place[2],
                        "derived": bool(changes),
                        "changes": changes,
                        "era": case["kind"],
                        "txid": case["txid"],
                        "tip": block["tip"],
                        "tx": case["tx"],
                        **({"variants": dict(case["offline"])} if case["offline"] else {}),
                        "utxo": [{"id": t.hex(), "index": i, "era": found[(t, i)][0],
                                  "output": found[(t, i)][1].hex()}
                                 for t, i in case["keys"] if (t, i) in found],
                    },
                }
            spec["blocks"].append(block)
        path = Path(temporary) / "spec.json"
        path.write_text(json.dumps(spec))
        done = subprocess.run([*reference.UNSHARE, "--", sys.executable,
                               str(Path(__file__).resolve()), "serve", str(path)])
        if done.returncode:
            raise SystemExit(f"the reference run failed with {done.returncode}")


def main():
    if sys.argv[1:2] == ["serve"]:
        serve(sys.argv[2])
        return
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--network", required=True, choices=sorted(NETWORKS))
    parser.add_argument("--immutable", required=True, type=Path)
    parser.add_argument("cases", nargs="*")
    args = parser.parse_args()
    names = args.cases or [n for n, c in CASES.items() if c[0] == args.network]
    for name in names:
        if CASES[name][0] != args.network:
            parser.error(f"{name} is not a {args.network} case")
    reference_inputs(args.network)  # fetch before the network is gone
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    record(args.network, args.immutable, names)


if __name__ == "__main__":
    main()
