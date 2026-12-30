#!/usr/bin/env python3
"""Compare the lines of pkg/estimatecheck with the stock answers of its records.

    estimatecheck IMMUTABLE_DIR NETWORK RECORD... | python3 tools/estimate/compare.py

Each line holds the conditions and the estimate that Marrow's committed state gives the record's
transaction. The conditions must equal the stock parameters of the record, and the estimate what
stock Ogmios answered: the same budgets, or the same failed redeemers for the same reasons.
Exit status 1 if a line differs.
"""
import json
import sys

# The codes of the per-script errors of Ogmios's `ScriptExecutionFailure` (3010).
KINDS = {3004: "Context", 3011: "MissingScript", 3012: "ScriptFailure", 3110: "UnknownPointer"}


def pointer(validator):
    return validator["purpose"], validator["index"]


def budgets(items):
    return sorted((*pointer(i["validator"]), i["budget"]["memory"], i["budget"]["cpu"]) for i in items)


def differences(got, record):
    conditions = record["conditions"]
    for key in ("protocol_version", "max_tx_units", "cost_models"):
        if key in got and got[key] != conditions[key]:
            yield f"{key}: {got[key]} is not the stock {conditions[key]}"
    ogmios = record["stock"]["ogmios"]
    if "result" in ogmios:
        if got.get("failed") or budgets(got.get("result", [])) != budgets(ogmios["result"]):
            yield f"estimate {got.get('result')} failed {got.get('failed')}, stock {ogmios['result']}"
    elif ogmios["error"]["code"] == 3010:
        stock = sorted((*pointer(i["validator"]), KINDS.get(i["error"]["code"], str(i["error"]["code"])))
                       for i in ogmios["error"]["data"])
        ours = sorted((*pointer(i["validator"]), i["kind"]) for i in got.get("failed", []))
        if ours != stock:
            yield f"failures {ours}, stock {stock}"
    else:
        yield f"stock refused the transaction: {ogmios['error']['message']}"


def main():
    failed = False
    lines = [line for line in sys.stdin if line.startswith("{")]
    for line in lines:
        got = json.loads(line)
        with open(got["record"]) as stream:
            record = json.load(stream)
        found = list(differences(got, record))
        print(f"{'differs' if found else 'same'}: {got['record']}")
        for difference in found:
            print(f"  {difference}")
        failed = failed or bool(found)
    sys.exit(1 if failed or not lines else 0)


if __name__ == "__main__":
    main()
