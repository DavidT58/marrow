#!/usr/bin/env python3
"""CPU time of libmarrow_plutus and of the official uplc on scripts that use a whole
transaction budget of mainnet, for each builtin and for the machine steps.

usage: python3 tests/plutus_times.py UPLC_DIR [--library DIR] [--only REGEX] [--report FILE]
       [--no-145] [--dump DIR]

Each script calls one builtin in a loop with fixed arguments of one size until a budget of
10,000,000,000 steps or 14,000,000 memory is used. The library runs it as PlutusV3 of
cardano-node 11.2.4 at protocol 11; uplc 1.71 (`time`) and uplc 1.45 (`benchmark`, for the
builtins of protocol 10) run the same program. Startup and parsing are not in these times. Run
it on one CPU: taskset -c N python3 tests/plutus_times.py ...
"""

import argparse
import json
import os
import random
import re
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from plutus_builtins import (  # noqa: E402
    BLS_R, G1, G2, NAMES, ROOT, UNIT, Ed25519, Library, Reference, Secp256k1, app, b_data, boolean, bs, builtin,
    challenge, con_list, constr_data, data, i_data, list_data, map_data, num, pattern, tagged_hash, text,
    value_text, word)

BUDGET = (10_000_000_000, 14_000_000)
V3 = (171, 3, 11, "1.71.0.0", "E")


def loop(body, count, bindings):
    """A script that evaluates body count times, after it binds the named values once."""
    iterate = (f"(lam self (lam n (force [{builtin('ifThenElse')} "
               f"[(builtin lessThanEqualsInteger) n (con integer 0)] (delay {UNIT}) "
               f"(delay [(lam u [self self [(builtin subtractInteger) n (con integer 1)]]) {body}])])))")
    term = f"[(lam f [f f (con integer {count})]) {iterate}]"
    for name, value in reversed(bindings):
        term = f"[(lam {name} {term}) {value}]"
    return f"(program 1.1.0 {term})"


def script(calls, count, bindings):
    body = calls[0] if len(calls) == 1 else f"(constr 0 {' '.join(calls)})"
    return loop(body, count, bindings)


class Runner:
    def __init__(self, reference, library, directory):
        self.reference, self.library = reference, library
        self.directory = directory
        self.costs = reference.costs(V3[3], V3[4], V3[1])

    def units(self, flat):
        status, used = self.library.evaluate(*V3[:3], flat, self.costs)
        if status != 0:
            raise ValueError(f"status {status}, used {used}")
        return used

    def fit(self, call, bindings):
        """The script with the most calls that fit the budget, and its units."""
        def flat(calls, count):
            program = script(calls, count, bindings)
            encoded = self.reference.flat(program)
            if encoded is None:
                raise ValueError(f"uplc convert refuses {program[:300]}")
            return encoded

        one = self.units(flat([call], 1))
        each = max(1, int(min(BUDGET[0] / max(1, one[0]), BUDGET[1] / max(1, one[1])) / 8))
        calls = [call] * min(20, each)
        first, second = self.units(flat(calls, 1)), self.units(flat(calls, 2))
        step = (second[0] - first[0], second[1] - first[1])
        count = int(min((BUDGET[0] - first[0]) // step[0], (BUDGET[1] - first[1]) // step[1])) + 1
        if count < 1:
            raise ValueError(f"one call does not fit: {first}")
        program = flat(calls, count)
        return program, self.units(program), count * len(calls)

    def library_ms(self, program, repeat):
        times = []
        for _ in range(repeat):
            began = time.process_time()
            status, used = self.library.evaluate(*V3[:3], program, self.costs)
            times.append((time.process_time() - began) * 1000)
            assert status == 0, (status, used)
        return statistics.median(times)

    def uplc_ms(self, program, version, variant, repeat):
        path = self.directory / "program.flat"
        path.write_bytes(program)
        command = [self.reference.binaries[version]]
        if version == "1.71.0.0":
            command += ["time", "-i", path, "--if", "flat", "-S", variant, "-n", str(repeat), "--raw"]
        else:
            command += ["benchmark", "-i", path, "--if", "flat", "-S", variant, "-T", "2"]
        done = subprocess.run(command, capture_output=True, text=True, timeout=600)
        if done.returncode != 0:
            raise ValueError(f"uplc {version}: {done.stdout[-300:]} {done.stderr[-300:]}")
        if version == "1.71.0.0":
            return float(done.stdout) / 1e6  # nanoseconds
        value, unit = re.search(r"^mean\s+([\d.]+) (\S+)", done.stdout, re.M).groups()
        return float(value) * {"ns": 1e-6, "μs": 1e-3, "us": 1e-3, "ms": 1.0, "s": 1000.0}[unit]


def signature_bindings():
    """Valid signatures of the three schemes over messages of several sizes."""
    bindings = {}
    curve = Ed25519
    secret, nonce = 5**40 % curve.order, 7**40 % curve.order
    key = curve.encode(curve.mul(secret, curve.base()))
    r = curve.encode(curve.mul(nonce, curve.base()))
    for size in [32, 1024, 8192, 65536]:
        message = pattern(size)
        s = (nonce + challenge(r, key, message) * secret) % curve.order
        bindings[f"ed25519 {size}"] = [("k", bs(key)), ("m", bs(message)), ("s", bs(r + s.to_bytes(32, "little")))]
    secp = Secp256k1
    secret = 3**120 % secp.n
    point = secp.mul(secret, secp.g)
    message = pattern(32)
    z = int.from_bytes(message, "big")
    k = 11**60 % secp.n
    rx = secp.mul(k, secp.g)[0] % secp.n
    s = pow(k, secp.n - 2, secp.n) * (z + rx * secret) % secp.n
    s = min(s, secp.n - s)
    bindings["ecdsa 32"] = [("k", bs(secp.compress(point))), ("m", bs(message)), ("s", bs(word(rx) + word(s)))]
    secret = secret if point[1] % 2 == 0 else secp.n - secret
    for size in [32, 8192, 65536]:
        message = pattern(size)
        point_k = secp.mul(k, secp.g)
        nonce = k if point_k[1] % 2 == 0 else secp.n - k
        rx = point_k[0]
        e = int.from_bytes(tagged_hash(b"BIP0340/challenge", word(rx) + word(point[0]) + message), "big") % secp.n
        bindings[f"schnorr {size}"] = [("k", bs(word(point[0]))), ("m", bs(message)),
                                      ("s", bs(word(rx) + word((nonce + e * secret) % secp.n)))]
    return bindings


def variants():
    """(builtin, label, call, bindings)."""
    rng = random.Random(3)

    def integer(words):
        return num(rng.getrandbits(64 * words - 1) | 1 << (64 * words - 2) | 1)

    for name in NAMES[:10]:
        for words in [1, 4, 16, 100, 1000]:
            divisor = max(1, words // 2) if name in ("divideInteger", "quotientInteger", "remainderInteger",
                                                     "modInteger") else words
            yield name, f"{words}x{divisor} words", app(name, "x", "y"), [("x", integer(words)),
                                                                          ("y", integer(divisor))]
    for words in [1, 8, 32, 128]:
        for parity, low in [("odd", 1), ("even", 0)]:
            modulus = num(rng.getrandbits(64 * words - 1) | 1 << (64 * words - 2) | low)
            yield "expModInteger", f"{words} words, {parity} modulus", app("expModInteger", "b", "e", "m"), [
                ("b", integer(words)), ("e", integer(words)), ("m", modulus)]
        yield "expModInteger", f"{words} words, e=-1", app("expModInteger", "b", num(-1), "m"), [
            ("b", num(2**(64 * words - 8) + 3)), ("m", num(2**(64 * words - 1) + 1))]
    sizes = [0, 32, 1024, 8192, 65536]
    for size in sizes:
        x, y = bs(pattern(size)), bs(pattern(size))
        for name in ["appendByteString", "equalsByteString", "lessThanByteString", "lessThanEqualsByteString"]:
            yield name, f"{size} B", app(name, "x", "y"), [("x", x), ("y", y)]
        yield "consByteString", f"{size} B", app("consByteString", num(7), "x"), [("x", x)]
        yield "sliceByteString", f"{size} B", app("sliceByteString", num(1), num(size), "x"), [("x", x)]
        yield "lengthOfByteString", f"{size} B", app("lengthOfByteString", "x"), [("x", x)]
        if size:
            yield "indexByteString", f"{size} B", app("indexByteString", "x", num(size - 1)), [("x", x)]
        for name in ["sha2_256", "sha3_256", "blake2b_256", "keccak_256", "blake2b_224", "ripemd_160",
                     "complementByteString", "countSetBits", "findFirstSetBit", "bData"]:
            yield name, f"{size} B", app(name, "x"), [("x", x)]
        zeros = bs(bytes(size))
        yield "countSetBits", f"{size} B zero", app("countSetBits", "x"), [("x", zeros)]
        yield "findFirstSetBit", f"{size} B zero", app("findFirstSetBit", "x"), [("x", zeros)]
        for name in ["andByteString", "orByteString", "xorByteString"]:
            yield name, f"{size} B", app(name, boolean(True), "x", "y"), [("x", x), ("y", y)]
        for shift in [1, 13]:
            for name in ["shiftByteString", "rotateByteString"]:
                yield name, f"{size} B by {shift}", app(name, "x", num(shift)), [("x", x)]
        if size:
            yield "readBit", f"{size} B", app("readBit", "x", num(8 * size - 1)), [("x", x)]
        yield "byteStringToInteger", f"{size} B", app("byteStringToInteger", boolean(True), "x"), [("x", x)]
        yield "byteStringToInteger", f"{size} B little", app("byteStringToInteger", boolean(False), "x"), [("x", x)]
        if size <= 8192:
            value = num(int.from_bytes(pattern(size) or b"\x00", "big"))
            yield "integerToByteString", f"{size} B", app("integerToByteString", boolean(True), num(0), "v"), [("v", value)]
            yield "integerToByteString", f"{size} B little", app("integerToByteString", boolean(False), num(0), "v"), [
                ("v", value)]
            yield "replicateByte", f"{size} B", app("replicateByte", num(size), num(255)), []
    for length, count in [(32, 1), (4096, 1), (4096, 100), (4096, 1000), (4096, 4000)]:
        indices = con_list("integer", [str(rng.randrange(8 * length)) for _ in range(count)])
        yield "writeBits", f"{length} B, {count} bits", app("writeBits", "x", "i", boolean(True)), [
            ("x", bs(pattern(length))), ("i", indices)]
    for size in [1, 64, 1024, 8192]:
        ascii_text, wide = text("a" * size), text("€𝄞" * (size // 2 + 1))
        for label, value in [(f"{size} ascii", ascii_text), (f"{size} multibyte", wide)]:
            yield "appendString", label, app("appendString", "x", "x"), [("x", value)]
            yield "equalsString", label, app("equalsString", "x", "y"), [("x", value), ("y", value)]
            yield "encodeUtf8", label, app("encodeUtf8", "x"), [("x", value)]
        yield "decodeUtf8", f"{size} B ascii", app("decodeUtf8", "x"), [("x", bs(b"a" * size))]
        yield "decodeUtf8", f"{size} B multibyte", app("decodeUtf8", "x"), [("x", bs("€".encode() * size))]
    yield "ifThenElse", "", app("ifThenElse", boolean(True), "x", "x"), [("x", UNIT)]
    yield "chooseUnit", "", app("chooseUnit", UNIT, "x"), [("x", UNIT)]
    for size in [1, 1024]:
        yield "trace", f"{size} chars", app("trace", "t", "x"), [("t", text("a" * size)), ("x", UNIT)]
    pair = "(con (pair integer integer) (1, 2))"
    yield "fstPair", "", app("fstPair", "p"), [("p", pair)]
    yield "sndPair", "", app("sndPair", "p"), [("p", pair)]
    for size in [1, 1000]:
        items = con_list("integer", ["1"] * size)
        datas = con_list("data", [i_data(1)] * size)
        for label, value in [(f"{size} constants", items), (f"{size} data", app("unListData", data(list_data(
                *[i_data(1)] * size))))]:
            yield "chooseList", label, app("chooseList", "l", "l", "l"), [("l", value)]
            for name in ["headList", "tailList", "nullList"]:
                yield name, label, app(name, "l"), [("l", value)]
        yield "mkCons", f"{size} constants", app("mkCons", num(1), "l"), [("l", items)]
        yield "mkCons", f"{size} data", app("mkCons", "d", "l"), [("d", data(i_data(1))), ("l", datas)]
        yield "mkCons", f"{size} consed data", app("mkCons", "d", app("mkCons", "d", "l")), [
            ("d", data(i_data(1))), ("l", datas)]
        yield "listData", f"{size}", app("listData", "l"), [("l", datas)]
        yield "constrData", f"{size}", app("constrData", num(1), "l"), [("l", datas)]
        yield "mapData", f"{size}", app("mapData", "l"), [("l", con_list("(pair data data)",
                                                                       ["(I 1, I 2)"] * size))]
        yield "dropList", f"{size} by {size}", app("dropList", num(size), "l"), [("l", datas)]
        yield "dropList", f"{size} by {size} constants", app("dropList", num(size), "l"), [("l", items)]
        yield "listToArray", f"{size}", app("listToArray", "l"), [("l", items)]
        yield "listToArray", f"{size} data", app("listToArray", "l"), [("l", datas)]
        array = f"(con (array integer) [{', '.join(['1'] * size)}])"
        yield "lengthOfArray", f"{size}", app("lengthOfArray", "a"), [("a", array)]
        yield "indexArray", f"{size}", app("indexArray", "a", num(size - 1)), [("a", array)]
    deep = i_data(1)
    for _ in range(100):
        deep = list_data(deep)
    shapes = {
        "int": i_data(5), "bytes 64": b_data(pattern(64)), "bytes 10000": b_data(pattern(10000)),
        "big int": i_data(2**8000), "list 1000": list_data(*[i_data(7)] * 1000),
        "map 500": map_data(*[(i_data(k), b_data(b"abc")) for k in range(500)]), "depth 100": deep,
        "constr 100": constr_data(0, *[constr_data(130, b_data(pattern(70))) for _ in range(100)]),
    }
    for label, shape in shapes.items():
        binding = [("d", data(shape))]
        yield "serialiseData", label, app("serialiseData", "d"), binding
        yield "equalsData", label, app("equalsData", "d", "e"), [("d", data(shape)), ("e", data(shape))]
        yield "chooseData", label, app("chooseData", "d", UNIT, UNIT, UNIT, UNIT, UNIT), binding
        yield "mkPairData", label, app("mkPairData", "d", "d"), binding
    yield "unConstrData", "", app("unConstrData", "d"), [("d", data(constr_data(1, i_data(1))))]
    yield "unMapData", "", app("unMapData", "d"), [("d", data(map_data((i_data(1), i_data(2)))))]
    yield "unListData", "", app("unListData", "d"), [("d", data(list_data(i_data(1))))]
    yield "unIData", "", app("unIData", "d"), [("d", data(i_data(1)))]
    yield "unIData", "big", app("unIData", "d"), [("d", data(i_data(2**8000)))]
    yield "unBData", "", app("unBData", "d"), [("d", data(b_data(b"x")))]
    for size in [1, 1024, 8192]:
        yield "iData", f"{size} B", app("iData", "x"), [("x", num(2**(8 * size - 1)))]
    yield "mkNilData", "", app("mkNilData", UNIT), []
    yield "mkNilPairData", "", app("mkNilPairData", UNIT), []
    for scheme, bindings in signature_bindings().items():
        name = {"ed25519": "verifyEd25519Signature", "ecdsa": "verifyEcdsaSecp256k1Signature",
                "schnorr": "verifySchnorrSecp256k1Signature"}[scheme.split()[0]]
        yield name, f"{scheme.split()[1]} B", app(name, "k", "m", "s"), bindings
    for curve, generator in [("G1", G1), ("G2", G2)]:
        prefix = f"bls12_381_{curve}_"
        setup = [("g", app(prefix + "uncompress", bs(generator))),
                 ("h", app(prefix + "scalarMul", num(123456789), app(prefix + "uncompress", bs(generator))))]
        for name in ["add", "equal"]:
            yield prefix + name, "", app(prefix + name, "g", "h"), setup
        for name in ["neg", "compress"]:
            yield prefix + name, "", app(prefix + name, "h"), setup
        yield prefix + "uncompress", "", app(prefix + "uncompress", bs(generator)), []
        yield prefix + "uncompress", "other", app(prefix + "uncompress", "c"), [
            ("c", app(prefix + "compress", app(prefix + "scalarMul", num(987654321), app(
                prefix + "uncompress", bs(generator)))))]
        for label, scalar in [("small", 2), ("255 bits", BLS_R - 2), ("negative", -(BLS_R // 3)),
                              ("4000 bits", 2**4000 + 12345)]:
            yield prefix + "scalarMul", label, app(prefix + "scalarMul", num(scalar), "h"), setup
        for size, dst in [(0, 0), (32, 43), (32, 255), (1024, 43), (65536, 43)]:
            yield prefix + "hashToGroup", f"{size} B, tag {dst}", app(prefix + "hashToGroup", "m", "t"), [
                ("m", bs(pattern(size))), ("t", bs(pattern(dst)))]
        name = prefix + "multiScalarMul"
        for count in [1, 2, 10, 100, 300, 1000]:
            points = con_list(f"bls12_381_{curve}_element", [])
            for _ in range(count):
                points = app("mkCons", "h", points)
            scalars = con_list("integer", [str(rng.randrange(BLS_R)) for _ in range(count)])
            yield name, f"{count} points", app(name, "s", "p"), [("h", setup[1][1]), ("s", scalars), ("p", points)]
    g1 = app("bls12_381_G1_uncompress", bs(G1))
    g2 = app("bls12_381_G2_uncompress", bs(G2))
    pair = [("p", app("bls12_381_G1_scalarMul", num(5), g1)), ("q", app("bls12_381_G2_scalarMul", num(7), g2))]
    yield "bls12_381_millerLoop", "", app("bls12_381_millerLoop", "p", "q"), pair
    loops = pair + [("a", app("bls12_381_millerLoop", "p", "q"))]
    yield "bls12_381_mulMlResult", "", app("bls12_381_mulMlResult", "a", "a"), loops
    yield "bls12_381_finalVerify", "", app("bls12_381_finalVerify", "a", "a"), loops
    for currencies, tokens in [(1, 1), (10, 10), (50, 40), (1, 1000), (400, 1)]:
        entries = [(c.to_bytes(4, "big"), [(t.to_bytes(4, "big"), 100) for t in range(tokens)])
                   for c in range(currencies)]
        value = value_text(entries)
        label = f"{currencies}x{tokens}"
        policy, token = bs(entries[-1][0]), bs(entries[-1][1][-1][0])
        yield "lookupCoin", label, app("lookupCoin", policy, token, "v"), [("v", value)]
        yield "insertCoin", label, app("insertCoin", policy, token, num(5), "v"), [("v", value)]
        yield "insertCoin", label + " new", app("insertCoin", bs(b"z"), token, num(5), "v"), [("v", value)]
        yield "unionValue", label, app("unionValue", "v", "v"), [("v", value)]
        yield "unionValue", label + " with one", app("unionValue", "v", "w"), [
            ("v", value), ("w", value_text([(b"\x00\x00\x00\x00", [(b"new", 1)])]))]
        yield "valueContains", label, app("valueContains", "v", "v"), [("v", value)]
        yield "scaleValue", label, app("scaleValue", num(3), "v"), [("v", value)]
        yield "valueData", label, app("valueData", "v"), [("v", value)]
        yield "unValueData", label, app("unValueData", "d"), [("d", app("valueData", value))]
    yield "machine", "apply and lambda", "[(lam a [(lam b b) a]) (con unit ())]", []
    yield "machine", "force and delay", "(force (force (delay (delay (con unit ())))))", []
    yield "machine", "constr and case", "(case (constr 1 (con unit ()) (con unit ())) (lam a (lam b a)) (lam a (lam b b)))", []
    yield "machine", "case on a list", "(case l (lam h (lam t h)) (con integer 0))", [("l", con_list("integer", ["1"]))]
    yield "machine", "case on an integer", "(case (con integer 2) x x x)", [("x", UNIT)]
    yield "machine", "partial builtin", "(lam q [(builtin addInteger) q])", []
    yield "machine", "deep environment", "v", [("v", UNIT)] + [(f"w{i}", UNIT) for i in range(30)]
    yield "machine", "constant", "(con integer 1)", []


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("uplc", type=Path)
    parser.add_argument("--library", type=Path, default=ROOT / "pkg/plutus/lib")
    parser.add_argument("--only", default="")
    parser.add_argument("--report", type=Path)
    parser.add_argument("--no-145", action="store_true", help="compare with uplc 1.71 only")
    parser.add_argument("--dump", type=Path, help="also write each program and the cost array, to profile them")
    options = parser.parse_args()
    reference, library = Reference(options.uplc), Library(options.library)
    availability = json.loads((ROOT / "native/plutus/testdata/availability.json").read_text())["releases"]
    rows = []
    with tempfile.TemporaryDirectory() as directory:
        runner = Runner(reference, library, Path(directory))
        print(f"{'builtin':34} {'arguments':26} {'calls':>7} {'library':>9} {'1.71':>9} {'1.45':>9} "
              f"{'/1.71':>6} {'/1.45':>6}", flush=True)
        for name, label, call, bindings in variants():
            if options.only and not re.search(options.only, f"{name} {label}"):
                continue
            try:
                program, used, calls = runner.fit(call, bindings)
                if options.dump:
                    options.dump.mkdir(parents=True, exist_ok=True)
                    (options.dump / "costs.cbor").write_bytes(runner.costs)
                    (options.dump / (re.sub(r"\W+", "_", f"{name} {label}") + ".flat")).write_bytes(program)
                ours = runner.library_ms(program, 7)
                new = runner.uplc_ms(program, "1.71.0.0", "E", 7)
                tags = [NAMES.index(n) for n in re.findall(r"\(builtin (\w+)\)", str(script([call], 1, bindings)))]
                since = availability["145"]["3"]
                old = None
                if not options.no_145 and all(t < len(since) and 0 < since[t] <= 10 for t in tags) and \
                        name != "machine":
                    old = runner.uplc_ms(program, "1.45.0.0", "C", 7)
            except ValueError as error:
                print(f"{name:34} {label:26} skipped: {str(error)[:120]}", flush=True)
                continue
            row = {"builtin": name, "arguments": label, "calls": calls, "used": used, "library_ms": ours,
                   "uplc171_ms": new, "uplc145_ms": old}
            rows.append(row)
            cell = lambda v: f"{v:9.2f}" if v else f"{'':9}"
            ratio = lambda v: f"{ours / v:6.2f}" if v else f"{'':6}"
            print(f"{name:34} {label:26} {calls:7} {cell(ours)} {cell(new)} {cell(old)} {ratio(new)} {ratio(old)}",
                  flush=True)
            if options.report:
                options.report.write_text(json.dumps(rows, indent=1))
    slow = [r for r in rows if r["library_ms"] > max(30, 1.2 * min(x for x in [r["uplc171_ms"], r["uplc145_ms"]] if x))]
    print(f"{len(rows)} scripts, {len(slow)} over 1.2 times uplc and over 30 ms")
    for r in slow:
        print(f"  {r['builtin']} {r['arguments']}: {r['library_ms']:.1f} ms, uplc {r['uplc171_ms']:.1f} ms")
    return 0


if __name__ == "__main__":
    sys.exit(main())
