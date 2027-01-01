#!/usr/bin/env python3
"""Compare the lines of pkg/estimatecheck with the stock answers of its records.

    estimatecheck IMMUTABLE_DIR NETWORK RECORD... | python3 tools/estimate/compare.py RECORD...

Each line holds the conditions and the estimate that Marrow's committed state gives the record's
transaction. The conditions must equal the stock parameters of the record, and the estimate what
stock Ogmios answered: the same budgets, or the same failed redeemers for the same reasons, with
the same `validationError` and `traces` for a script that failed.
Ogmios 6 does not evaluate Alonzo transactions. Only with --alonzo-cli, the record of an Alonzo
transaction without an Ogmios answer is compared with the budgets of its stock CLI answer
(fixtures/estimate/record_alonzo.py). A record with an Ogmios answer is always compared with it.
Exit status 1 if a record is missing, repeated, unexpected or different.
"""
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'clients'))
import minicbor  # noqa: E402

ALONZO = 5  # the block kind of `era`
PURPOSES = ("spend", "mint", "publish", "withdraw", "vote", "propose")

# The codes that Ogmios gives the per-script errors of `ScriptExecutionFailure` (3010), by the
# kind that estimatecheck states.
CODES = {"Context": 3004, "MissingScript": 3011, "ScriptFailure": 3012, "BudgetExceeded": 3012,
         "UnknownPointer": 3110}


def pointer(validator):
    return validator["purpose"], validator["index"]


def budgets(items):
    return sorted((*pointer(i["validator"]), i["budget"]["memory"], i["budget"]["cpu"]) for i in items)


def stock_failures(items):
    """((purpose, index), (code, validationError, traces)) of each redeemer that stock Ogmios
    failed; the texts only for a script that failed (3012)."""
    for item in items:
        error = item["error"]
        texts = error["data"] if error["code"] == 3012 else {}
        yield pointer(item["validator"]), (error["code"], texts.get("validationError"), texts.get("traces"))


def our_failures(items):
    """The same of a line of estimatecheck."""
    for item in items:
        yield pointer(item["validator"]), (CODES[item["kind"]], item.get("validationError"), item.get("traces"))


def redeemers(record):
    """All witness pointers. A stock error lists only the ones that failed."""
    raw = bytes.fromhex(record["tx"])
    witnesses = minicbor.items(raw, 0)[1][0]
    fields = minicbor.items(raw, witnesses)
    for (key, _), (at, _) in zip(fields[::2], fields[1::2]):
        if minicbor.value(raw, key) == 5:
            entries = minicbor.items(raw, at)
            if raw[at] >> 5 == 5:  # map of [purpose, index] to [data, units]
                entries = entries[::2]
            for start, _ in entries:
                tag, index = minicbor.items(raw, start)[:2]
                yield PURPOSES[minicbor.value(raw, tag[0])], minicbor.value(raw, index[0])


def stock_answer(record, alonzo_cli):
    """The Ogmios answer of the record or, with `alonzo_cli` for an Alonzo record without one,
    its CLI budgets in the same form: the CLI lists them by descending pointer, and
    `stock.cli.pointers` names the redeemer of each. None if there is no such answer."""
    stock = record["stock"]
    if "ogmios" in stock:
        return stock["ogmios"]
    if not (alonzo_cli and record["era"] == ALONZO and stock["cli"]["exit"] == 0):
        return None
    pairs = zip(stock["cli"]["pointers"], stock["cli"]["answer"], strict=True)
    return {"result": [{"validator": pointer, "budget": {
        "memory": cost["executionUnits"]["memory"], "cpu": cost["executionUnits"]["steps"]}}
        for pointer, cost in pairs]}


def differences(got, record, alonzo_cli):
    conditions = record["conditions"]
    for key in ("protocol_version", "max_tx_units", "cost_models"):
        if key not in got:
            yield f"missing {key}"
        elif got[key] != conditions[key]:
            yield f"{key} differs from stock"
    if not all(isinstance(got.get(key), list) for key in ("result", "failed")):
        yield "expected both result and failed lists"
        return
    expected = sorted(redeemers(record))
    observed = sorted(pointer(i["validator"]) for key in ("result", "failed") for i in got[key])
    if observed != expected:
        yield f"redeemer pointers {observed}, witnesses {expected}"
    ogmios = stock_answer(record, alonzo_cli)
    if ogmios is None:
        yield "no stock Ogmios answer (only --alonzo-cli takes the CLI answer of an Alonzo record)"
        return
    if "result" in ogmios:
        if got.get("failed") or budgets(got.get("result", [])) != budgets(ogmios["result"]):
            yield f"estimate {got.get('result')} failed {got.get('failed')}, stock {ogmios['result']}"
    elif ogmios["error"]["code"] == 3010:
        stock = dict(stock_failures(ogmios["error"]["data"]))
        ours = dict(our_failures(got.get("failed", [])))
        for at in sorted(stock.keys() | ours.keys()):
            if ours.get(at) != stock.get(at):
                yield f"failure of {at}: {ours.get(at)}, stock {stock.get(at)}"
    else:
        yield f"stock refused the transaction: {ogmios['error']['message']}"


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--alonzo-cli", action="store_true",
                        help="compare an Alonzo record without an Ogmios answer with its CLI answer")
    parser.add_argument("records", nargs="+", metavar="RECORD", help="one path per distinct record")
    args = parser.parse_args()
    remaining = set(args.records)
    if len(remaining) != len(args.records):
        parser.error("a record is listed twice")
    failed = False
    for line in sys.stdin:
        got = json.loads(line)
        name = got["record"]
        if name not in remaining:
            print(f"unexpected or repeated: {name}")
            failed = True
            continue
        remaining.remove(name)
        with open(name) as stream:
            record = json.load(stream)
        found = list(differences(got, record, args.alonzo_cli))
        print(f"{'differs' if found else 'same'}: {got['record']}")
        for difference in found:
            print(f"  {difference}")
        failed = failed or bool(found)
    for name in sorted(remaining):
        print(f"missing: {name}")
    sys.exit(1 if failed or remaining else 0)


if __name__ == "__main__":
    main()
