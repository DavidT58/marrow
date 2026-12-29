#!/usr/bin/env python3
"""Rebuild the update-proposal samples of pkg/updates from public Vector data.

    python3 fixtures/updates/extract.py TESTNET_IMMUTABLE MAINNET_IMMUTABLE \\
        [TESTNET_EPOCH_PARAMS MAINNET_EPOCH_PARAMS]

Inputs:
  - the Shelley and Alonzo genesis files that fixtures/profiles/manifest.json pins (downloaded from
    their pinned commits and checked by SHA-256),
  - the closed chunks of a Vector ImmutableDB: every transaction with body key 6 before the first
    Conway block, and the first and last block slot of each epoch,
  - optionally the published parameter history, one captured answer of each network's
    GET https://v2.koios.vector.<network>.apexfusion.org/api/v1/epoch_params?order=epoch_no.asc
    Without it the reference rows of the fixture stay.

It writes a missing fixture and refuses one that differs from its sources.
"""
import datetime
import hashlib
import json
import struct
import sys
import urllib.request
from decimal import Decimal
from fractions import Fraction
from pathlib import Path

HERE = Path(__file__).resolve().parent
MANIFEST = HERE.parent / "profiles" / "manifest.json"
KOIOS = "https://v2.koios.vector.{}.apexfusion.org/api/v1/epoch_params?order=epoch_no.asc"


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
    if major == 7:
        return at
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


def items(data, at):
    """The start offsets of the elements of the array or map at `at` (keys and values)."""
    major, value, at = head(data, at)
    count = None if value is None else value * (2 if major == 5 else 1)
    starts = []
    while data[at] != 0xFF if count is None else len(starts) < count:
        starts.append(at)
        at = skip(data, at)
    return starts


def uint(data, at):
    major, value, _ = head(data, at)
    assert major == 0
    return value


def blocks(directory):
    """Each block of the ImmutableDB with the header hash of its secondary index."""
    for n in range(len(list(directory.glob("*.chunk")))):
        data = (directory / f"{n:05d}.chunk").read_bytes()
        secondary = (directory / f"{n:05d}.secondary").read_bytes()
        entries = [secondary[i:i + 56] for i in range(0, len(secondary), 56)]
        offsets = [struct.unpack_from(">Q", e)[0] for e in entries] + [len(data)]
        for i, entry in enumerate(entries):
            yield data[offsets[i]:offsets[i + 1]], entry[16:48]


def scan(directory, byron_epoch_slots, epoch_slots):
    """Epoch spans and update transactions up to the first Conway block."""
    start_epoch = None
    epochs, updates = [], []
    for block, block_hash in blocks(Path(directory)):
        kind = block[1]
        if kind <= 1:
            continue
        parts = items(block, 2)
        slot = uint(block, items(block, items(block, parts[0])[0])[1])
        if start_epoch is None:
            # The first Shelley block is in the first Byron-sized span of its epoch.
            start_epoch = slot // byron_epoch_slots
            start_slot = start_epoch * byron_epoch_slots
        epoch = start_epoch + (slot - start_slot) // epoch_slots
        if not epochs or epochs[-1][0] != epoch:
            assert not epochs or epoch == epochs[-1][0] + 1, "an epoch without blocks"
            epochs.append([epoch, kind, slot, slot])
        assert epochs[-1][1] == kind
        epochs[-1][3] = slot
        if kind == 7:
            return start_epoch, start_slot, epochs, updates
        invalid = [uint(block, at) for at in items(block, parts[4])] if kind >= 5 else []
        for index, body in enumerate(items(block, parts[1])):
            fields = items(block, body)
            for k in range(0, len(fields), 2):
                if uint(block, fields[k]) == 6:
                    assert index not in invalid, "a phase-2 invalid update is not applied"
                    updates.append({
                        "slot": slot, "block": block_hash.hex(), "tx": index,
                        "body": block[body:skip(block, body)].hex(),
                    })
    raise SystemExit(f"{directory}: no Conway block")


def ratio(value):
    fraction = Fraction(value)
    return [fraction.numerator, fraction.denominator]


def pinned_genesis(profile, era):
    source, pin = profile["source"], profile["genesis"][era]
    repository = source["repository"].removeprefix("https://github.com/")
    url = f"https://raw.githubusercontent.com/{repository}/{source['commit']}/{source['directory']}/{pin['path']}"
    with urllib.request.urlopen(url, timeout=60) as response:
        data = response.read()
    if hashlib.sha256(data).hexdigest() != pin["sha256"]:
        raise SystemExit(f"{url}: not the pinned bytes")
    return json.loads(data, parse_float=Decimal)


def genesis_values(shelley, alonzo):
    pp = shelley["protocolParams"]
    assert pp["extraEntropy"] == {"tag": "NeutralNonce"}
    units = lambda u: [u["exUnitsMem"], u["exUnitsSteps"]]
    costs = lambda m: m if isinstance(m, list) else [m[name] for name in sorted(m)]
    return {
        "quorum": shelley["updateQuorum"],
        "delegates": [[key, d["delegate"]] for key, d in sorted(shelley["genDelegs"].items())],
        "shelley": {
            "protocol": [pp["protocolVersion"]["major"], pp["protocolVersion"]["minor"]],
            "min_fee_a": pp["minFeeA"], "min_fee_b": pp["minFeeB"],
            "max_block_body_size": pp["maxBlockBodySize"], "max_tx_size": pp["maxTxSize"],
            "max_block_header_size": pp["maxBlockHeaderSize"], "key_deposit": pp["keyDeposit"],
            "pool_deposit": pp["poolDeposit"], "e_max": pp["eMax"], "n_opt": pp["nOpt"],
            "a0": ratio(pp["a0"]), "rho": ratio(pp["rho"]), "tau": ratio(pp["tau"]),
            "d": ratio(pp["decentralisationParam"]), "min_utxo_value": pp["minUTxOValue"],
            "min_pool_cost": pp["minPoolCost"],
        },
        "alonzo": {
            "coins_per_utxo_word": alonzo["lovelacePerUTxOWord"],
            "prices": [ratio(alonzo["executionPrices"]["prMem"]), ratio(alonzo["executionPrices"]["prSteps"])],
            "max_tx_units": units(alonzo["maxTxExUnits"]),
            "max_block_units": units(alonzo["maxBlockExUnits"]),
            "max_value_size": alonzo["maxValueSize"],
            "collateral_percentage": alonzo["collateralPercentage"],
            "max_collateral_inputs": alonzo["maxCollateralInputs"],
            "cost_v1": costs(alonzo["costModels"]["PlutusV1"]),
            "cost_v2": costs(alonzo["costModels"]["PlutusV2"]),
        },
    }


def published_row(r):
    """The fields of one epoch_params row that the pre-Conway parameters have. As db-sync records
    them, minUTxOValue is 0 from Alonzo on, d is 0 in Babbage and the coins per UTxO word or byte
    share one column."""
    scripts = r["price_mem"] is not None
    pair = lambda a, b: [r[a], r[b]] if scripts else None
    return {
        "protocol": [r["protocol_major"], r["protocol_minor"]],
        "min_fee_a": r["min_fee_a"], "min_fee_b": r["min_fee_b"],
        "max_block_body_size": r["max_block_size"], "max_tx_size": r["max_tx_size"],
        "max_block_header_size": r["max_bh_size"], "key_deposit": int(r["key_deposit"]),
        "pool_deposit": int(r["pool_deposit"]), "e_max": r["max_epoch"], "n_opt": r["optimal_pool_count"],
        "a0": ratio(r["influence"]), "rho": ratio(r["monetary_expand_rate"]),
        "tau": ratio(r["treasury_growth_rate"]), "d": ratio(r["decentralisation"]),
        "min_utxo_value": int(r["min_utxo_value"]), "min_pool_cost": int(r["min_pool_cost"]),
        "coins_per_utxo": None if r["coins_per_utxo_size"] is None else int(r["coins_per_utxo_size"]),
        "prices": [ratio(r["price_mem"]), ratio(r["price_step"])] if scripts else None,
        "max_tx_units": pair("max_tx_ex_mem", "max_tx_ex_steps"),
        "max_block_units": pair("max_block_ex_mem", "max_block_ex_steps"),
        "max_value_size": r["max_val_size"], "collateral_percentage": r["collateral_percent"],
        "max_collateral_inputs": r["max_collateral_inputs"],
    }


def reference(network, path, first, last):
    """The published history of epochs `first` to `last` as runs of equal rows."""
    rows = {r["epoch_no"]: r for r in json.loads(Path(path).read_bytes(), parse_float=Decimal)}
    runs, costs = [], None
    for epoch in range(first, last + 1):
        r = rows[epoch]
        assert r["extra_entropy"] is None
        if r["price_mem"] is not None and epoch < last:
            models = {name: r["cost_models"][name] for name in ("PlutusV1", "PlutusV2")}
            assert costs in (None, models), "cost models changed before Conway"
            costs = models
        row = published_row(r)
        if not runs or {k: v for k, v in runs[-1].items() if k != "since"} != row:
            runs.append({"since": epoch, **row})
    retrieved = datetime.datetime.fromtimestamp(Path(path).stat().st_mtime, datetime.timezone.utc)
    return {
        "source": KOIOS.format(network),
        "retrieved": retrieved.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "epochs": [first, last],
        "cost_v1": costs["PlutusV1"], "cost_v2": costs["PlutusV2"],
        "rows": runs,
    }


def render(value, depth=0):
    """JSON with one line for each row or update and each flat list."""
    if isinstance(value, dict):
        if depth > 1:
            return json.dumps(value)
        inner = ",\n".join(f"{' ' * (depth + 1)}{json.dumps(k)}: {render(v, depth + 1)}" for k, v in value.items())
        return "{\n" + inner + "\n" + " " * depth + "}"
    if isinstance(value, list) and value and isinstance(value[0], (dict, list)) and depth <= 2:
        inner = ",\n".join(" " * (depth + 1) + json.dumps(v) for v in value)
        return "[\n" + inner + "\n" + " " * depth + "]"
    return json.dumps(value)


def main(argv):
    if len(argv) not in (2, 4):
        raise SystemExit(__doc__)
    profiles = {p["name"]: p for p in json.loads(MANIFEST.read_bytes())["profiles"]}
    for at, network in enumerate(("testnet", "mainnet")):
        profile = profiles[f"vector-{network}"]
        shelley = pinned_genesis(profile, "shelley")
        k, epoch_slots = shelley["securityParam"], shelley["epochLength"]
        f = Fraction(shelley["activeSlotsCoeff"])
        start_epoch, start_slot, epochs, updates = scan(argv[at], 10 * k, epoch_slots)
        path = HERE / f"vector-{network}.json"
        if len(argv) == 4:
            published = reference(network, argv[2 + at], start_epoch, epochs[-1][0])
        else:
            published = json.loads(path.read_bytes())["reference"]
        sample = {
            "shelley_epoch": start_epoch, "shelley_slot": start_slot, "epoch_slots": epoch_slots,
            "stability_window": -(-3 * k * f.denominator // f.numerator),
            "genesis": genesis_values(shelley, pinned_genesis(profile, "alonzo")),
            "epochs": epochs, "updates": updates, "reference": published,
        }
        if path.exists():
            current = json.loads(path.read_bytes())
            current["reference"].pop("retrieved")
            expected = json.loads(json.dumps(sample))
            expected["reference"].pop("retrieved")
            if current != expected:
                raise SystemExit(f"{path}: differs from its sources")
        else:
            path.write_text(render(sample) + "\n")
        print(f"{path.name}: {len(epochs)} epochs, {len(updates)} update transactions")


if __name__ == "__main__":
    main(sys.argv[1:])
