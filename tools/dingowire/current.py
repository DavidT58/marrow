#!/usr/bin/env python3
"""Write the compact current matrix of fixtures/dingowire/mapping.json from read-only results:

    python3 tools/dingowire/current.py --revision REV fixtures/dingowire/mapping.json RESULT...

RESULT is the file of `lab.py --read-only --json`, one per network. Only the "current" key of
the mapping is replaced. Probes that are alike are only counted; every other one stays in
"differences" with its class, its compare.REASONS tags and, for a client, the status on each
node. "v23" says which Marrow answers of the extra version another client reads alike from
stock."""
import argparse
import json
import sys
from pathlib import Path

import compare


def shown(row, node):
    """A client result of `node`: an alike row keeps one reply for all."""
    return row.get("reply") or row[node]


def v23_answers(rows):
    """The client probes that Marrow answers at the extra version: the number whose answer a
    stock node gives to another client at its own version, and the others."""
    stock = {}
    for row in rows:
        result = shown(row, "stock")
        if result["status"] == "ok":
            stock.setdefault(row["probe"], set()).add(result.get("sha256"))
    same, other = 0, []
    for row in rows:
        if "v23-extra" in row.get("why", ()) and row["marrow"]["status"] == "ok":
            if row["marrow"].get("sha256") in stock.get(row["probe"], ()):
                same += 1
            else:
                other.append(f"{row['client']} {row['probe']}")
    return {"same_as_stock_through_another_client": same, "not_confirmed": other}


def marrow_unexplained(row):
    """Whether Marrow differs from its reference (stock, or Dingo where stock refuses the
    version) and no tag says why."""
    kind = row["class"]
    return (kind in ("marrow-differs", "marrow-follows-dingo", "all-differ")
            or kind.startswith("without-marrow")) and not row.get("why")


def wire_summary(rows):
    """Counts of probes (not of versions): at the versions that stock offers, those where all
    three reply alike and those where Marrow replies as stock does; at the extra version,
    where Marrow replies as Dingo does."""
    def probes(rows):
        return {(row["group"], row["name"]) for row in rows}

    stock = [row for row in rows if not row["class"].startswith(("no-stock", "dingo-only"))]
    extra = [row for row in rows if row["class"].startswith("no-stock")]
    return {
        "probes": len(probes(rows)), "at_stock_versions": len(probes(stock)),
        "all_three_alike": len(probes(stock) - probes(
            row for row in stock if row["class"] not in compare.ALIKE)),
        "marrow_as_stock": len(probes(stock) - probes(
            row for row in stock if row["class"] not in (*compare.ALIKE, "dingo-differs"))),
        "extra_version": len(probes(extra)),
        "extra_version_marrow_as_dingo": len(probes(extra) - probes(
            row for row in extra if row["class"] != "no-stock-same"))}


def network(result):
    """The compact matrix of the results of one network."""
    wire, clients = result["wire"], result.get("clients", [])
    differences, review = {}, []
    for row in wire:
        if row["class"] not in compare.ALIKE:
            key = "wire", tuple(row.get("why", ())), row["class"], None
            versions = f" [{row['versions']}]" if "versions" in row else ""
            label = f"{row['group']}/{row['name']}{versions}"
            differences.setdefault(key, []).append(label)
            if marrow_unexplained(row):
                review.append(label)
    per_client = {}
    for row in clients:
        entry = per_client.setdefault(row["client"],
                                      {"probes": 0, "ok": dict.fromkeys(compare.NODES, 0)})
        entry["probes"] += 1
        for node in compare.NODES:
            entry["ok"][node] += shown(row, node)["status"] == "ok"
        if row["class"] not in compare.ALIKE:
            status = " ".join(f"{node}={row[node]['status']}" for node in compare.NODES)
            key = row["client"], tuple(row.get("why", ())), row["class"], status
            differences.setdefault(key, []).append(row["probe"])
            if marrow_unexplained(row):
                review.append(f"{row['client']} {row['probe']}")
    found = {"stock": result["stock"], "chunks": result["chunks"], "tip_era": result["era"],
             "wire": wire_summary(wire), "marrow_without_reason": review,
             "working": result["working"], "mempool_capacity": result["mempool_capacity"]}
    if clients:
        found["clients"] = {
            name: {"version": result["client_versions"][name],
                   "negotiation": result["negotiation"][name],
                   "support": result["client_support"][name], **entry}
            for name, entry in per_client.items()}
        found["v23"] = v23_answers(clients)
    found["differences"] = [
        {"of": of, "why": list(why), "class": kind, **({"status": status} if status else {}),
         "probes": names}
        for (of, why, kind, status), names in differences.items()]
    return found


def current(results, revision):
    if any(result.get("mode") != "read-only" for result in results):
        raise ValueError("only read-only results state current support")
    marrow = {result["marrow_sha256"] for result in results}
    dingo = {result["dingo"]["version"] for result in results}
    if len(marrow) != 1 or len(dingo) != 1:
        raise ValueError(f"results of different builds: marrow {marrow}, dingo {dingo}")
    return {"captured": max(result["captured"] for result in results), "mode": "read-only",
            "marrow": {"revision": revision, "sha256": marrow.pop()}, "dingo": dingo.pop(),
            "caveats": results[0]["caveats"], "reasons": compare.REASONS,
            "networks": {result["network"]: network(result) for result in results}}


def layout(value, indent=0):
    """JSON on one line while it is short; else one line per entry, and each object of a list
    on its own line."""
    text = json.dumps(value)
    if len(text) <= 100 - indent or not isinstance(value, (dict, list)):
        return text
    if isinstance(value, dict):
        entries = [f"{json.dumps(k)}: {layout(v, indent + 1)}" for k, v in value.items()]
        start, end = "{", "}"
    else:
        entries = [json.dumps(v) if isinstance(v, dict) else layout(v, indent + 1)
                   for v in value]
        start, end = "[", "]"
    pad = "\n" + " " * (indent + 1)
    return start + pad + ("," + pad).join(entries) + "\n" + " " * indent + end


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--revision", required=True, help="the source revision of the build")
    parser.add_argument("mapping", type=Path)
    parser.add_argument("results", type=Path, nargs="+")
    args = parser.parse_args(argv)
    mapping = json.loads(args.mapping.read_text())
    try:
        mapping["current"] = current([json.loads(path.read_text()) for path in args.results],
                                     args.revision)
    except ValueError as error:
        parser.error(str(error))
    args.mapping.write_text(layout(mapping) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
