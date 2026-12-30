#!/usr/bin/env python3
"""Compare the lines of pkg/estimatecheck with the stock answers of its records.

    estimatecheck IMMUTABLE_DIR NETWORK RECORD... | python3 tools/estimate/compare.py RECORD...

Each line holds the conditions and the estimate that Marrow's committed state gives the record's
transaction. The conditions must equal the stock parameters of the record, and the estimate what
stock Ogmios answered: the same budgets, or the same failed redeemers for the same reasons.
Exit status 1 if a record is missing, repeated, unexpected or different.
"""
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'clients'))
import minicbor  # noqa: E402

PURPOSES = ("spend", "mint", "publish", "withdraw", "vote", "propose")

# The codes of the per-script errors of Ogmios's `ScriptExecutionFailure` (3010).
KINDS = {3004: "Context", 3011: "MissingScript", 3012: "ScriptFailure", 3110: "UnknownPointer"}


def pointer(validator):
    return validator["purpose"], validator["index"]


def budgets(items):
    return sorted((*pointer(i["validator"]), i["budget"]["memory"], i["budget"]["cpu"]) for i in items)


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


def differences(got, record):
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
    remaining = set(sys.argv[1:])
    if not remaining or len(remaining) != len(sys.argv) - 1:
        raise SystemExit("usage: compare.py RECORD... (one path per distinct record)")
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
        found = list(differences(got, record))
        print(f"{'differs' if found else 'same'}: {got['record']}")
        for difference in found:
            print(f"  {difference}")
        failed = failed or bool(found)
    for name in sorted(remaining):
        print(f"missing: {name}")
    sys.exit(1 if failed or remaining else 0)


if __name__ == "__main__":
    main()
