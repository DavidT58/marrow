#!/usr/bin/env python3
"""Rebuild vectors.json, the reference vectors of pkg/fees, with the offline `transaction`
commands of the pinned cardano-cli releases: the minimum fee of a built transaction and the
minimum coin of an output.

    python3 fixtures/fees/make.py RELEASES_DIR

RELEASES_DIR holds `VERSION/cardano-cli` for the releases of fixtures/profiles/manifest.json. A
row lists the releases that give it, and the script fails when two releases disagree. The
parameters are the ones of Vector mainnet except where a case changes them. Review the diff.
"""
import json
import re
import subprocess
import sys
import tempfile
from fractions import Fraction
from pathlib import Path

HERE = Path(__file__).resolve().parent
ALL = ["10.1.4", "10.5.3", "11.2.4"]

# The fee and deposit parameters are what the vectors depend on. The other fields only have to
# satisfy the reader of the protocol parameter file, and the cost models only change the hash of
# the script data, not the size of a transaction.
PARAMS = {
    "txFeePerByte": 45, "txFeeFixed": 156253, "utxoCostPerByte": 4310,
    "executionUnitPrices": {"priceMemory": 0.0577, "priceSteps": 0.0000721},
    "minFeeRefScriptCostPerByte": 15, "collateralPercentage": 150, "maxCollateralInputs": 3,
    "maxTxSize": 16384, "maxValueSize": 5000, "maxBlockBodySize": 180224, "maxBlockHeaderSize": 1100,
    "maxTxExecutionUnits": {"memory": 16000000, "steps": 10000000000},
    "maxBlockExecutionUnits": {"memory": 80000000, "steps": 40000000000},
    "costModels": {"PlutusV1": [0] * 166, "PlutusV2": [0] * 175, "PlutusV3": [0] * 297},
    "protocolVersion": {"major": 10, "minor": 0}, "stakeAddressDeposit": 5000000,
    "stakePoolDeposit": 50000000000000, "minPoolCost": 0, "poolRetireMaxEpoch": 18,
    "stakePoolTargetNum": 100, "poolPledgeInfluence": 0, "monetaryExpansion": 0.00001,
    "treasuryCut": 0.000001, "govActionDeposit": 1000000000, "govActionLifetime": 10,
    "dRepDeposit": 2000000, "dRepActivity": 7300, "committeeMinSize": 0, "committeeMaxTermLength": 1825,
    "dRepVotingThresholds": dict.fromkeys(
        ["committeeNoConfidence", "committeeNormal", "hardForkInitiation", "motionNoConfidence", "ppEconomicGroup",
         "ppGovGroup", "ppNetworkGroup", "ppTechnicalGroup", "treasuryWithdrawal", "updateToConstitution"], 0),
    "poolVotingThresholds": dict.fromkeys(
        ["committeeNoConfidence", "committeeNormal", "hardForkInitiation", "motionNoConfidence", "ppSecurityGroup"], 0.51),
}

KEY = bytes(range(28))
ALWAYS = {"type": "PlutusScriptV3", "description": "", "cborHex": "46450101002499"}
V2 = {"type": "PlutusScriptV2", "description": "", "cborHex": "46450100002499"}
NATIVE = {"type": "sig", "keyHash": KEY.hex()}
TXIN = "0" * 64 + "#0"
COLLATERAL = "1" * 64 + "#1"
CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def bech32(data):
    def polymod(values):
        chk = 1
        for v in values:
            top = chk >> 25
            chk = (chk & 0x1FFFFFF) << 5 ^ v
            for i, g in enumerate([0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]):
                chk ^= g if (top >> i) & 1 else 0
        return chk

    bits, value, out = 0, 0, []
    for byte in data:
        value = (value << 8) | byte
        bits += 8
        while bits >= 5:
            bits -= 5
            out.append((value >> bits) & 31)
    if bits:
        out.append((value << (5 - bits)) & 31)
    hrp = "addr"
    expanded = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    check = polymod(expanded + out + [0] * 6) ^ 1
    return hrp + "1" + "".join(CHARSET[d] for d in out + [(check >> 5 * (5 - i)) & 31 for i in range(6)])


ENTERPRISE = bech32(bytes([0x61]) + KEY)
BASE = bech32(bytes([0x01]) + KEY + bytes(range(100, 128)))


def head(data, at):
    major, info = data[at] >> 5, data[at] & 31
    if info < 24:
        return major, info, at + 1
    if info == 31:
        return major, None, at + 1
    width = 1 << (info - 24)
    return major, int.from_bytes(data[at + 1:at + 1 + width], "big"), at + 1 + width


def skip(data, at):
    major, value, at = head(data, at)
    if value is None:
        while data[at] != 0xFF:
            at = skip(data, at)
        return at + 1
    if major in (2, 3):
        return at + value
    if major == 6:
        return skip(data, at)
    for _ in range(value if major == 4 else 2 * value if major == 5 else 0):
        at = skip(data, at)
    return at


def items(data, at=0):
    """The elements of the array, or the keys and values of the map, at `at`, past a set tag."""
    major, value, at = head(data, at)
    if major == 6:
        major, value, at = head(data, at)
    count = None if value is None else value * (2 if major == 5 else 1)
    out = []
    while (count is None and data[at] != 0xFF) or (count is not None and len(out) < count):
        end = skip(data, at)
        out.append(data[at:end])
        at = end
    return out


def fields(data):
    parts = items(data)
    return {head(parts[i], 0)[1]: parts[i + 1] for i in range(0, len(parts), 2)}


def redeemers(wits):
    """[memory, steps] of each redeemer of a witness set, in the map or the list form."""
    field = fields(wits).get(5)
    if field is None:
        return []
    if head(field, 0)[0] == 5:
        parts = items(field)
        rows = [items(parts[i + 1])[1] for i in range(0, len(parts), 2)]
    else:
        rows = [items(row)[3] for row in items(field)]
    return [[head(unit, 0)[1] for unit in items(ex)] for ex in rows]


def uint_length(n):
    return 1 if n < 24 else 2 if n < 256 else 3 if n < 65536 else 5 if n < 1 << 32 else 9


class Cli:
    def __init__(self, releases, version, changes):
        self.exe = releases / version / "cardano-cli"
        self.params = {**PARAMS, **changes}
        self.dir = tempfile.TemporaryDirectory()
        cwd = Path(self.dir.name)
        files = {
            "params.json": self.params, "always.plutus": ALWAYS, "v2.plutus": V2, "native.script": NATIVE,
            "meta.json": {"1": "marrow", "2": [1, 2, 3], "3": "x" * 60},
            "datum.json": {"constructor": 0, "fields": [{"bytes": "ab" * 64}, {"int": 7}]},
        }
        for name, value in files.items():
            (cwd / name).write_text(json.dumps(value))

    def run(self, *args):
        p = subprocess.run([str(self.exe), *args], cwd=self.dir.name, capture_output=True, text=True)
        if p.returncode:
            raise RuntimeError(f"{self.exe.parent.name} {' '.join(args)}: {p.stderr.strip()[:600]}")
        return p.stdout

    def build(self, era, args):
        self.run(era, "transaction", "build-raw", *args, "--fee", "0",
                 "--protocol-params-file", "params.json", "--out-file", "tx.json")
        return bytes.fromhex(json.loads((Path(self.dir.name) / "tx.json").read_text())["cborHex"])


def ratio(value):
    f = Fraction(str(value))
    return [f.numerator, f.denominator]


def out(coin):
    return ["--tx-out", f"{ENTERPRISE}+{coin}"]


def script_spend(steps, memory):
    return ["--tx-in", TXIN, "--tx-in-script-file", "always.plutus", "--tx-in-redeemer-value", "1",
            "--tx-in-execution-units", f"({steps}, {memory})", "--tx-in-collateral", COLLATERAL, *out(1000000)]


def fee_cases():
    one = ["--tx-in", TXIN, *out(1000000)]
    yield "one-output", "conway", one, 0, {}, ALL
    yield "forty-outputs", "conway", ["--tx-in", TXIN] + sum((out(1000000 + i) for i in range(40)), []), 0, {}, ALL
    yield "metadata", "conway", [*one, "--metadata-json-file", "meta.json"], 0, {}, ALL
    # The rounding of the execution unit prices: (steps, memory).
    for steps, memory in [(0, 0), (1, 0), (0, 1), (0, 10000), (10000000, 0), (0, 10001), (1000, 10), (1, 17),
                          (10000000000, 16000000), (123456789, 987654), (13869, 2)]:
        yield f"units-{steps}-{memory}", "conway", script_spend(steps, memory), 0, {}, ALL
    two = ["--tx-in", TXIN, "--tx-in-script-file", "always.plutus", "--tx-in-redeemer-value", "1",
           "--tx-in-execution-units", "(0, 1)", "--tx-in", "2" * 64 + "#0", "--tx-in-script-file",
           "always.plutus", "--tx-in-redeemer-value", "2", "--tx-in-execution-units", "(0, 1)",
           "--tx-in-collateral", COLLATERAL, *out(1000000)]
    yield "two-redeemers", "conway", two, 0, {}, ALL
    for ref in [1, 25599, 25600, 25601, 51199, 51200, 51201, 76800, 102400, 128000, 153600, 179200,
                204800, 204801, 1048576]:
        yield f"ref-{ref}", "conway", one, ref, {}, ALL
    for price in [1, 44, 0.5, 15.000001, 0]:
        for ref in [1, 25599, 76801, 204799]:
            yield f"ref-{ref}-price-{price}", "conway", one, ref, {"minFeeRefScriptCostPerByte": price}, ["10.5.3"]
    yield "units-and-ref", "conway", script_spend(7654321, 1234567), 40000, {}, ALL
    yield "cardano-units", "conway", script_spend(2000000000, 7000000), 0, \
        {"txFeePerByte": 44, "txFeeFixed": 155381}, ALL
    # Before Conway reference scripts cost nothing.
    yield "babbage-one-output", "babbage", one, 40000, {}, ["10.1.4"]
    yield "babbage-units", "babbage", ["--tx-in", TXIN, "--tx-in-script-file", "v2.plutus", "--tx-in-datum-value", "0",
                                       "--tx-in-redeemer-value", "1", "--tx-in-execution-units", "(123456789, 987654)",
                                       "--tx-in-collateral", COLLATERAL, *out(1000000)], 40000, {}, ["10.1.4"]


def utxo_cases():
    pid = ["11" * 28, "22" * 28, "33" * 28]
    datum_hash = ["--tx-out-datum-hash", "ab" * 32]
    inline = ["--tx-out-inline-datum-file", "datum.json"]
    yield "lovelace-enterprise", "conway", ENTERPRISE, [], [], {}, ALL
    yield "lovelace-base", "conway", BASE, [], [], {}, ALL
    yield "one-empty-name", "conway", ENTERPRISE, [(pid[0], "", 1)], [], {}, ALL
    yield "one-long-name", "conway", BASE, [(pid[0], "cd" * 32, 2 ** 40)], [], {}, ALL
    yield "two-policies", "conway", BASE, [(pid[0], "41", 1), (pid[1], "41", 5)], [], {}, ALL
    yield "hundred-assets", "conway", BASE, [(pid[i % 3], f"{i:04x}", 1) for i in range(100)], [], {}, ALL
    yield "datum-hash", "conway", BASE, [], datum_hash, {}, ALL
    yield "inline-datum", "conway", BASE, [], inline, {}, ALL
    yield "reference-plutus", "conway", BASE, [], ["--tx-out-reference-script-file", "always.plutus"], {}, ALL
    yield "reference-native", "conway", ENTERPRISE, [], ["--tx-out-reference-script-file", "native.script"], {}, ALL
    yield "cost-per-byte-1", "conway", ENTERPRISE, [], [], {"utxoCostPerByte": 1}, ALL
    yield "cost-per-byte-large", "conway", ENTERPRISE, [(pid[0], "41", 1)], [], {"utxoCostPerByte": 1000000}, ALL
    yield "babbage-datum", "babbage", BASE, [(pid[0], "41", 1)], inline, {}, ["10.1.4"]


def fee_row(releases, version, name, era, args, ref, changes):
    cli = Cli(releases, version, changes)
    tx = cli.build(era, args)
    body, wits, *rest = items(tx)
    aux = None if rest[-1] == b"\xf6" else rest[-1]
    text = cli.run(era, "transaction", "calculate-min-fee", "--tx-body-file", "tx.json", "--protocol-params-file",
                   "params.json", "--witness-count", "0", "--reference-script-size", str(ref), "--output-text")
    fee = int(re.search(r"\d+", text).group())
    p = cli.params
    return {
        "name": name, "era": era,
        # calculate-min-fee writes its result into the body and repeats until it holds, so the
        # body that it sizes has the fee where build-raw wrote zero.
        "body": len(body) - 1 + uint_length(fee), "witnesses": len(wits),
        "auxiliary": None if aux is None else len(aux),
        "redeemers": redeemers(wits), "ref_script_bytes": ref,
        "per_byte": p["txFeePerByte"], "fixed": p["txFeeFixed"],
        "price_memory": ratio(p["executionUnitPrices"]["priceMemory"]),
        "price_steps": ratio(p["executionUnitPrices"]["priceSteps"]),
        "ref_script_per_byte": ratio(p["minFeeRefScriptCostPerByte"]),
        "fee": fee,
    }


def utxo_row(releases, version, name, era, address, assets, extra, changes):
    cli = Cli(releases, version, changes)
    tail = "".join(f"+{q} {policy}{'.' + asset if asset else ''}" for policy, asset, q in assets)
    text = cli.run(era, "transaction", "calculate-min-required-utxo", "--protocol-params-file", "params.json",
                   "--tx-out", f"{address}+0{tail}", *extra)
    least = int(re.search(r"\d+", text).group())
    tx = cli.build(era, ["--tx-in", TXIN, "--tx-out", f"{address}+{least}{tail}", *extra])
    body = items(tx)[0]
    output = items(fields(body)[1])[0]
    return {"name": name, "era": era, "output": output.hex(), "coins_per_byte": cli.params["utxoCostPerByte"],
            "least": least}


def agreed(releases, versions, make, *args):
    rows = [make(releases, v, *args) for v in versions]
    if any(row != rows[0] for row in rows):
        raise RuntimeError(f"releases disagree: {rows}")
    return {**rows[0], "releases": versions}


def main():
    releases = Path(sys.argv[1]).resolve()
    report = {
        "fees": [agreed(releases, v, fee_row, name, era, args, ref, changes)
                 for name, era, args, ref, changes, v in fee_cases()],
        "utxos": [agreed(releases, v, utxo_row, name, era, address, assets, extra, changes)
                  for name, era, address, assets, extra, changes, v in utxo_cases()],
    }
    # One row on a line, so that a changed vector shows as a changed line.
    lines = {name: ",\n".join(json.dumps(row) for row in rows) for name, rows in report.items()}
    (HERE / "vectors.json").write_text(f'{{\n"fees": [\n{lines["fees"]}\n],\n"utxos": [\n{lines["utxos"]}\n]\n}}\n')
    print(len(report["fees"]), "fee rows,", len(report["utxos"]), "utxo rows")


if __name__ == "__main__":
    main()
