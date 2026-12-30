#!/usr/bin/env python3
"""Qualify one Marrow build as a relay on each network, in both launch modes.

    qualify.py run --candidate DIR --out DIR [--network NAME]... [--mode run|serve]...
                   [--source NAME=DIR]... [--chunks NAME=N]... [--timeout SECONDS] [--resume]
    qualify.py report DIR... --out DIR [--candidate DIR | --candidate-digest HEX]

A case is one network in one launch mode: run is the cardano-node contract, serve the Dingo
contract. A candidate DIR holds bin/marrow, lib/ and share/marrow/. For each case, run starts
the stock node of the network's launch release (tools/reference/reference.py --profile-release)
on a prefix and, in its private network, tests/relay.py twice: the raw local queries against a
stock downstream, then the external clients. On Prime and Vector the serve pass also checks
version 23 against converted stock answers. Without --source, Cardano uses its pinned prefix.
For long syncs the serve test sets the origin view lifetime to the sync timeout plus 30 s.
The default is each network in each mode. --resume keeps a case that passed with
the same build, harness and prefix.

report merges the records in the output folders of run, also of other machines. It takes a
record only for the same build, harness and profile pins, and only while its result files are
the recorded bytes. It lists each of the twelve cases.

A case is pass; fail: Marrow or a client failed or differed, or a required check did not run;
unavailable: an input or the stock reference was not usable, so the case says nothing; or
missing: no record. Exit status: 0 all pass, 1 a case fails, 2 no failure, but a case is
unavailable or missing or a record is rejected. A result is evidence for its recorded inputs
only. It does not decide a release gate.
"""
import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import time
import traceback
import uuid

sys.dont_write_bytecode = True  # leave the worktree of the lab modules unchanged
ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "tools/clients"), str(ROOT / "tools/reference")]
import modern  # noqa: E402  load the tracing proxy before the state query client
import matrix  # noqa: E402
import ogmios  # noqa: E402
import reference  # noqa: E402

NETWORKS = tuple(reference.NODE_RELEASES)
MODES = ("run", "serve")
# One relay.py run for each, so that a failed raw comparison does not hide the client results.
PASSES = {"raw": ("--downstream", "--matrix", "matrix.json"),
          "clients": ("--clients", "--client-report", "clients.json")}
RESULTS = ("reference.log", "reference.json", "passes.json", "raw.log", "clients.log",
           "matrix.json", "clients.json", "modern.json")
# The code and pins that decide a result. A record of other bytes is stale.
HARNESS = ("tests/relay.py", "tools/reference/reference.py", "tools/reference/labclock.c",
           "tools/reference/prefixes.json", "tools/clients/check.py", "tools/clients/matrix.py",
           "tools/clients/modern.py", "tools/clients/peer_oracle.py", "tools/clients/epoch_oracle.py",
           "fixtures/configanswer/prime-testnet-11.2.4.json",
           "fixtures/configanswer/prime-mainnet-11.2.4.json",
           "fixtures/configanswer/dingo-vector-testnet.json",
           "fixtures/configanswer/dingo-vector-mainnet.json",
           "tools/clients/ogmios.py", "tools/clients/n2c.py", "tools/clients/chain.py",
           "tools/clients/minicbor.py", "tools/state/n2c.py", "tools/state/utxo.py",
           "tools/cluster/peers.py", "tools/qualification/qualify.py",
           "fixtures/profiles/manifest.json")
CASE_SCHEMA = "marrow-qualification-case/1"
REPORT_SCHEMA = "marrow-qualification/1"
MATCH = ("match", "boundary-same")  # the good verdicts of a matrix comparison
ORDER = {"fail": 0, "pass": 1, "unavailable": 2}  # the status of a case run more than once
EXIT = {"pass": 0, "fail": 1, "incomplete": 2}
OUTSIDE = ("Not covered: forks and rollback under load, transaction submission, sync speed and "
           "the container image. On Apex, v23 checks use conversions, not a v23 reference node. "
           "UNCOMPARED probes are not evidence of equal results. A long serve sync extends "
           "the origin view lifetime for the pinned reader. It does not test expiry.")


class Misbound(Exception):
    """A record or file of another build, harness, profile or run."""


def bind(condition, message):
    if not condition:
        raise Misbound(message)


def load(path):
    return json.loads(path.read_bytes())


def save(path, value):
    part = path.with_name(path.name + ".part")
    part.write_text(value if isinstance(value, str) else json.dumps(value, indent=1) + "\n")
    part.replace(path)


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def cache_root():
    return Path(os.environ.get("MARROW_CACHE") or Path.home() / ".cache/marrow/m0").resolve()


def candidate(folder):
    """{digest, files} of a build. A linked directory, such as the profile cache that a lab build
    links, holds no bytes of the build: the manifest pins those files."""
    binary = folder / "bin/marrow"
    if not os.access(binary, os.X_OK):
        raise Misbound(f"{binary} is not an executable build")
    paths = [binary]
    for top in (folder / "lib", folder / "share/marrow"):
        for parent, _, names in os.walk(top):  # does not enter a linked directory
            paths += [Path(parent) / name for name in names]
    files = {str(path.relative_to(folder)): reference.sha256(path) for path in sorted(paths)}
    return {"digest": digest(files), "files": files}


def harness():
    files = {name: reference.sha256(ROOT / name) for name in HARNESS}
    return {"digest": digest(files), "files": files}


def profile(manifest, network):
    """The reviewed pins of a network, with the node that --profile-release runs."""
    entry = next(item for item in manifest["profiles"] if item["name"] == network)
    node = entry["reference"]["node"]
    return {"network_magic": entry["network_magic"], "node": node,
            "node_archive": reference.release(manifest, node)["sha256"],
            "source_commit": entry["source"]["commit"],
            "files": {pin["path"]: pin["sha256"] for pin in reference.config_pins(entry)},
            "modern_cli": next(r["cli"] for r in manifest["releases"] if r["node"] == modern.CLI),
            "launch_clients": entry["reference"]["clients"]}


def immutable_of(network, source):
    """The ImmutableDB folder of the prefix, as reference.py chooses it."""
    if source is None:
        return cache_root() / "reference/immutable" / network / "immutable"
    return source / "immutable" if (source / "immutable").is_dir() else source


def chunk_names(chunks, suffixes=("chunk", "primary", "secondary")):
    return [f"{chunk:05}.{suffix}" for chunk in range(chunks) for suffix in suffixes]


def prefix_digests(immutable, chunks):
    """The blocks of the prefix. Not the primary index, which the stock node rewrites in its
    copy of the last chunk."""
    return {name: reference.sha256(immutable / name)
            for name in chunk_names(chunks, ("chunk", "secondary"))}


def relay_evidence(text, network, mode, name, tip):
    """(checks that the log does not show, facts). Exit status 0 alone does not show what ran."""
    start = f"(?m)^{re.escape(network)}: "
    checks = {f"sync to block {tip['block']}": (f"origin to block {tip['block']} in ", 1),
              "block samples before and after the restart":
                  (r"stock block samples match over N2N (\d+), (\d+) blocks$", 2),
              "exact local answers": (r"(\d+) exact local answers at version (\d+)$", 1),
              "restart and signals": (f"{mode} passed pinned read, topology reload, cold restart, "
                                      "SIGTERM and SIGINT$", 1)}
    if name == "raw":
        checks["stock downstream"] = (
            "stock downstream reached the same hash through Marrow alone$", 1)
    if mode == "serve":
        checks["sync counters"] = ("network sync counters ", 1)
    missing, found = [], {}
    for check, (pattern, count) in checks.items():
        found[check] = re.findall(start + pattern, text)
        if len(found[check]) < count:
            missing.append(check)
    facts = {}
    if samples := found["block samples before and after the restart"]:
        facts["n2n"], facts["blocks_compared"] = map(int, samples[0])
    if answers := found["exact local answers"]:
        facts["local_answers"], facts["local_version"] = map(int, answers[0])
    return missing, facts


def listed(names, limit=3):
    more = len(names) - limit
    return ", ".join(names[:limit]) + (f" and {more} more" if more > 0 else "")


def raw_results(folder, network, release, magic, tip, mode):
    """(rows, reasons) of the matrix comparison, and of each version and query that did not run."""
    path = folder / "matrix.json"
    if not path.is_file():
        return [], ["raw: no results"]
    document = load(path)
    bind((document.get("network"), document.get("mode"), document.get("release"),
          document.get("magic"), document.get("target_mode")) == (network, "compare", release, magic, mode),
         "matrix.json is of another run")
    bind(document.get("point") == {"slot": tip["slot"], "hash": tip["hash"]}
         and document.get("era") == tip["era"], "matrix.json compares another point or era")
    results = document["results"]
    reasons = [f"raw: {document['failure']}"] if "failure" in document else []
    spec = matrix.RELEASES[release]
    native = set(spec.versions)
    offered = native | {23} if mode == "serve" else native
    if document.get("versions") != {"reference": sorted(native), "target": sorted(offered)}:
        reasons.append(f"raw: negotiated versions differ from the {mode} contract")

    def good(entry):
        if entry["group"] != "handshake":
            return entry["verdict"] in MATCH
        version = None if entry["name"] == "query" else int(entry["name"][1:])
        if mode == "serve":
            expected = matrix.serve_verdict(entry, native, version, magic)
            return expected in ("match", "serve-offer") and entry["verdict"] == expected
        expected = {"status": "ok", "reply": matrix.handshake_bytes(native, version, magic).hex()}
        return entry["verdict"] == "match" and entry["reference"] == entry["target"] == expected

    if bad := [entry for entry in results if not good(entry)]:
        counts = Counter(entry["verdict"] for entry in bad)
        names = [f"{entry['group']}/{entry['name']}"
                 + (f" v{entry['version']}" if "version" in entry else "") for entry in bad]
        reasons.append(f"raw: {', '.join(f'{n} {v}' for v, n in counts.items())}: {listed(names)}")
    probed = document.get("probed_versions", [])
    if probed != sorted(spec.versions):
        reasons.append(f"raw: probed node-to-client {matrix.ranges(probed) or 'none'}, "
                       f"not {matrix.ranges(spec.versions)}")
    offers = [f"v{version}" for version in matrix.OFFERS] + ["query"]
    shaken = {entry["name"] for entry in results if entry["group"] == "handshake"}
    if missing := [name for name in offers if name not in shaken]:
        reasons.append(f"raw: no handshake {listed(missing)}")
    era = matrix.ERAS.index(tip["era"])
    for version in probed:
        here = [entry for entry in results if entry.get("version") == version]
        groups = {entry["group"] for entry in here}
        required = ["acquire", "top", "hfc", "mismatch"]
        # Older clients can acquire a Babbage tip but cannot name that era.
        if era < spec.versions[version][1]:
            required.append("ledger")
        missing = [group for group in required if group not in groups]
        asked = {entry.get("tag") for entry in here if entry["group"] == "ledger"}
        missing += [f"tag {tag}" for tag in range(len(matrix.NAMES))  # 9 is GetCBOR
                    if era and tag != 9 and tag not in asked
                    and matrix.supported(spec, version, era, tag)]
        if missing:
            reasons.append(f"raw: no v{version} {listed(missing)}")
    counts = {}
    for entry in results:
        version = entry.get("version")
        if entry["group"] == "handshake" and entry["name"] != "query":
            version = int(entry["name"][1:])  # the offered version
        counts.setdefault((version, entry["group"]), Counter())[entry["verdict"]] += 1
    rows = [{"client": "raw", "release": release, "n2c": [] if version is None else [version],
             "family": family, "verdicts": dict(found)}
            for (version, family), found in counts.items()]
    return rows, reasons


def family(client, probe):
    if client != "ogmios":
        if "tx-mempool" in probe:
            return "tx-mempool"
        return "conway query" if probe.startswith("conway ") else "query"
    head = probe.split()[0]
    return "acquire" if head in ("acquire", "acquired") else head.partition("/")[0]


def client_results(folder, network, tip, mode):
    """(rows, reasons, coverage limits) of the external client check."""
    path = folder / "clients.json"
    if not path.is_file():
        return [], ["clients: no report"], {}
    document = load(path)
    bind(document["profile"] == network and document["tip"] == tip
         and document["ogmios"] == ogmios.OF_NETWORK[network], "clients.json is of another run")
    pool_limit = 1_048_576 if mode == "serve" else None
    bind(document["target_pool_limit"] == pool_limit, "clients.json has another pool limit")
    releases = {"ogmios": document["ogmios"], **document["cardano_cli"]}
    probes = document["probes"]
    reasons = [f"clients: no {client} probe ran" for client in ("ogmios", "cli")
               if not any(probe["client"] == client for probe in probes)]
    if document["errors"]:
        reasons.append(f"clients: {len(document['errors'])} proxy errors")
    if alone := [probe for probe in probes if "target" not in probe]:
        reasons.append(f"clients: {len(alone)} probes did not run against Marrow")
    if bad := [f"{p['verdict']} {p['client']} {p['probe']}" for p in probes
               if p["verdict"] != "PASS"]:
        reasons.append(f"clients: {len(bad)} failed: {listed(bad)}")
    accepted = {}
    for probe in probes:
        accepted.setdefault(probe["client"], set()).update(
            int(event.split()[2]) for events in probe.get("target_n2c", [])
            for event in events if event.startswith("handshake accept "))
    counts = {}
    for probe in probes:
        client = probe["client"]
        key = (client, family(client, probe["probe"]))
        found = counts.setdefault(key, (Counter(), Counter()))
        found[0][probe["verdict"]] += 1
        found[1][probe["stock"]] += 1
    rows = [{"client": client, "release": releases[client],
             "n2c": sorted(accepted[client]), "family": kind, "verdicts": dict(verdicts),
             "stock": dict(stock)} for (client, kind), (verdicts, stock) in counts.items()]
    limits = {"absent": document["absent"], "data": document["data"],
              "not_probed": list(document["not_probed"]), "target_pool_limit": pool_limit}
    return rows, reasons, limits


def needs_modern(network, mode, tip):
    return mode == "serve" and network not in reference.CARDANO_NETWORKS and tip["era"] != "Byron"


def modern_results(folder, network, pins, tip, binaries):
    """Treat a converted answer, a derived answer and an unverified answer separately."""
    path = folder / "modern.json"
    if not path.is_file():
        return [], ["v23: no results"], {}
    doc = load(path)
    bind((doc["schema"], doc["profile"], doc["tip"], doc["stock_version"], doc["target_pool_limit"])
         == ("marrow-modern-clients/1", network, tip, modern.STOCK[pins["node"]][0], 1_048_576),
         "modern.json is of another run")
    bind(doc["ogmios"] == modern.OGMIOS and doc["cardano_cli"] == {"cli": pins["modern_cli"]}
         and doc["binaries"] == binaries and binaries is not None and set(binaries) == {"cli", "ogmios"},
         "modern.json names other client binaries")
    clients = {"cli": pins["modern_cli"], "ogmios": modern.OGMIOS, "raw": modern.CLI}
    reasons = [f"v23: {problem}" for problem in doc["errors"]]
    if doc["negotiation"] != {client: [modern.VERSION] for client in clients}:
        reasons.append("v23: a client did not negotiate version 23 alone")
    probes = doc["probes"]
    totals = Counter(p["verdict"] for p in probes)
    if Counter(doc["totals"]) != totals:
        reasons.append("v23: the totals do not describe the probes")
    # A filtered run or a successful handshake alone cannot qualify the endpoint.
    required = {
        "raw": {"handshake", "top/GetChainPoint", "top/GetChainBlockNo", "top/GetSystemStart",
                "top/DebugLedgerConfig", "hfc/GetInterpreter", "hfc/GetCurrentEra", "ledger/0.GetLedgerTip",
                "ledger/3.GetCurrentPParams", "ledger/11.GetGenesisConfig", "ledger/13.DebugChainDepState"},
        "cli": {"query tip", "query slot-number", "query era-history", "query protocol-parameters",
                "query tx-mempool info"},
        "ogmios": {"queryNetwork/tip", "queryLedgerState/tip", "queryLedgerState/eraSummaries",
                   "queryLedgerState/protocolParameters", "acquired tip point", "mempool",
                   "chainsync rollback", "http queryLedgerState/tip"},
    }
    era = matrix.ERAS.index(tip["era"])
    # Probe names, not argument values, determine coverage. A tag absent from the
    # older reference still requires a response and a GetCBOR round trip.
    empty = dict.fromkeys(("pools", "credentials", "outputs", "addresses", "dreps", "cold", "hot", "actions"), ())
    raw = {f"{p.group}/{p.name}" for p in matrix.probes(
        matrix.RELEASES[modern.CLI], modern.VERSION, era, dict(empty, network=0), False)}
    seen, counts = set(), {}
    for p in probes:
        client, name, verdict, basis = p["client"], p["probe"], p["verdict"], p["compared"]
        if client not in clients or (client, name) in seen:
            reasons.append(f"v23: unexpected or repeated probe {client} {name}")
            continue
        seen.add((client, name))
        if client == "raw":
            raw.discard(name)
        if verdict == "PASS" and basis in ("converted-stock", "derived"):
            required[client].discard(name)
        elif (verdict != "UNCOMPARED" or basis not in ("none", "client-local") or not p["message"]
              or client == "raw" and name.endswith("+cbor")):
            reasons.append(f"v23: {client} {name}: {verdict} ({basis})")
        if p["target"] == "failed" or (client == "raw" and name == "handshake"
                                      and p["target"] != f"accepts {modern.VERSION}"):
            reasons.append(f"v23: {client} {name} did not work on the relay")
        found, statuses = counts.setdefault((client, basis), (Counter(), Counter()))
        found[verdict] += 1
        if p.get("stock") is not None:
            statuses[p["stock"]] += 1
    if raw:
        reasons.append(f"v23: missing raw probes: {listed(sorted(raw))}")
    for client, missing in required.items():
        if missing:
            reasons.append(f"v23: {client} missing comparisons: {listed(sorted(missing))}")
    rows = [{"client": f"v23-{client}", "release": clients[client], "n2c": doc["negotiation"].get(client, []),
             "family": basis, "verdicts": dict(values), "stock": dict(statuses)}
            for (client, basis), (values, statuses) in counts.items()]
    limits = {"absent": doc["absent"], "data": doc["data"] + doc["limitations"],
              "not_probed": list(doc["not_probed"])}
    return rows, reasons, limits


def reference_failure(folder, status):
    log = folder / "reference.log"
    lines = [line for line in log.read_text(errors="replace").splitlines()
             if line.strip()] if log.is_file() else []
    failed = [line for line in lines if line.startswith("reference: failed:")]
    detail = (failed or lines or ["no log"])[-1][:300]
    return f"the reference run ended with status {status}: {detail}"


def evaluate(folder, record):
    """(status, reasons, facts) of one case from its result files."""
    if record["preflight"]:
        return "unavailable", record["preflight"], {}
    status = record["reference_status"]
    if status not in (0, 1) or not (folder / "passes.json").is_file():
        return "unavailable", [reference_failure(folder, status)], {}
    network, mode, pins = record["network"], record["mode"], record["profile"]
    facts = load(folder / "reference.json")
    bind((facts["run_id"], facts["network"], facts["chunks"], facts["node_release"],
          facts["magic"]) == (record["run_id"], network, record["chunks"], pins["node"],
                              pins["network_magic"]), "reference.json is of another run")
    tip = facts["tip"]
    passes = load(folder / "passes.json")
    reasons, evidence = [], {}
    for name in PASSES:
        if name not in passes:
            reasons.append(f"{name}: relay.py did not run")
            continue
        text = (folder / f"{name}.log").read_text(errors="replace")
        if passes[name]["status"]:
            last = ([line for line in text.splitlines() if line.strip()] or ["no output"])[-1]
            reasons.append(f"{name}: relay.py exit {passes[name]['status']}: {last[:300]}")
        missing, evidence[name] = relay_evidence(text, network, mode, name, tip)
        reasons += [f"{name}: relay.py shows no {check}" for check in missing]
    raw_rows, raw_reasons = raw_results(folder, network, pins["node"], pins["network_magic"], tip, mode)
    client_rows, client_reasons, limits = client_results(folder, network, tip, mode)
    reasons += raw_reasons + client_reasons
    rows = raw_rows + client_rows
    if needs_modern(network, mode, tip):
        extra, failures, coverage = modern_results(folder, network, pins, tip, facts.get("modern_binaries"))
        rows.extend(extra)
        reasons.extend(failures)
        for key, entries in coverage.items():
            limits.setdefault(key, []).extend(f"v23: {entry}" for entry in entries)
    elif (folder / "modern.json").exists():
        raise Misbound("unexpected version 23 results")
    relay = evidence.get("raw") or evidence.get("clients") or {}
    if "local_answers" in relay:
        rows.append({"client": "relay.py", "release": pins["node"],
                     "n2c": [relay["local_version"]], "family": "local answers",
                     "verdicts": {"match": relay["local_answers"]}})
    result = {"tip": tip, "chunks": facts["chunks"], "prefix": facts["prefix"],
              "binaries": facts["binaries"], "modern_binaries": facts.get("modern_binaries"),
              "relay": relay, "rows": rows, "limits": limits}
    return "fail" if reasons else "pass", reasons, result


def seal(folder, record):
    """Bind the record to its result files and state their result."""
    record["files"] = {name: reference.sha256(folder / name) for name in RESULTS
                       if (folder / name).is_file()}
    try:
        record["status"], record["reasons"], _ = evaluate(folder, record)
    except Misbound as error:
        record["status"], record["reasons"] = "unavailable", [str(error)]
    record["finished"] = now()
    save(folder / "record.json", record)


def verify(path, manifest, current, expected=None):
    """The case of a record. Misbound unless the record, its files and `expected` agree."""
    record = load(path)
    folder = path.parent
    network, mode = record["network"], record["mode"]
    bind(record["schema"] == CASE_SCHEMA and network in NETWORKS and mode in MODES
         and (folder.parent.name, folder.name) == (network, mode), "not the record of its folder")
    bind(record["harness"]["digest"] == current["digest"], "stale: made with another harness")
    bind(record["profile"] == profile(manifest, network), "made with other profile pins")
    build = record["candidate"]
    bind(build["digest"] == digest(build["files"]), "the build digest is not that of its files")
    bind(expected in (None, build["digest"]), "made with another build")
    present = {name for name in RESULTS if (folder / name).is_file()}
    bind(present == set(record["files"]), "stale or missing result files")
    for name, value in record["files"].items():
        bind(reference.sha256(folder / name) == value, f"stale {name}")
    status, reasons, facts = evaluate(folder, record)
    bind((status, reasons) == (record["status"], record["reasons"]),
         "the record states another result than its files")
    return {"record": str(path), "network": network, "mode": mode, "status": status,
            "reasons": reasons, "host": record["host"], "candidate": build, **facts}


def merge(folders, expected=None):
    """The report of the records in `folders`."""
    manifest = load(reference.MANIFEST)
    current = harness()
    accepted, rejected = [], []
    for folder in folders:
        paths = sorted(folder.glob("*/*/record.json"))
        if not paths:
            rejected.append({"record": str(folder), "reason": "no case record"})
        for path in paths:
            try:
                accepted.append(verify(path, manifest, current, expected))
            except (Misbound, OSError, ValueError, KeyError, TypeError, IndexError) as error:
                reason = str(error) if isinstance(error, Misbound) else repr(error)
                rejected.append({"record": str(path), "reason": reason})
    if len({case["candidate"]["digest"] for case in accepted}) > 1:
        rejected += [{"record": case["record"], "reason": "records of several builds: name one "
                      "with --candidate or --candidate-digest"} for case in accepted]
        accepted = []
    cases, limits = [], {"not_probed": set(), "absent": {}, "data": {}, "launch_clients": {}}
    for network in NETWORKS:
        runs = [case for case in accepted if case["network"] == network]
        inputs = {digest([case["tip"], case["prefix"], case["binaries"]])
                  for case in runs if "tip" in case}
        if len(inputs) > 1:
            rejected.append({"record": network, "reason": "its runs have different prefixes, "
                             "end blocks or stock binaries"})
        for case in runs:
            found = case.get("limits", {})
            limits["not_probed"].update(found.get("not_probed", ()))
            for kind in ("absent", "data"):
                if found.get(kind):
                    limits[kind].setdefault(network, set()).update(found[kind])
        clients = profile(manifest, network)["launch_clients"]
        limits["launch_clients"][network] = [c for c in clients if "/ogmios:" not in c]
        for mode in MODES:
            here = [case for case in runs if case["mode"] == mode]
            entry = {"network": network, "mode": mode, "status": "missing", "reasons": []}
            if here:
                best = min(here, key=lambda case: ORDER[case["status"]])
                entry.update({key: best[key] for key in ("status", "tip", "chunks", "prefix",
                                                         "binaries", "relay", "rows")
                              if key in best})
                entry["node"] = profile(manifest, network)["node"]
                entry["reasons"] = list(dict.fromkeys(
                    reason for case in here if case["status"] == best["status"]
                    for reason in case["reasons"]))
                entry["hosts"] = sorted({case["host"] for case in here})
                entry["records"] = [case["record"] for case in here]
            cases.append(entry)
    statuses = {case["status"] for case in cases}
    status = ("fail" if "fail" in statuses else
              "incomplete" if rejected or statuses != {"pass"} else "pass")
    build = accepted[0]["candidate"] if accepted else None
    return {"schema": REPORT_SCHEMA, "status": status, "generated": now(), "candidate": build,
            "harness": current, "profiles": {n: profile(manifest, n) for n in NETWORKS},
            "cases": cases, "rejected": rejected,
            "limits": {"not_probed": sorted(limits["not_probed"]),
                       "absent": {k: sorted(v) for k, v in limits["absent"].items()},
                       "data": {k: sorted(v) for k, v in limits["data"].items()},
                       "launch_clients": limits["launch_clients"]}}


def passed(rows):
    """"good/asked" of each client release, with the node-to-client versions that it used."""
    groups = {}
    for row in rows:
        found = groups.setdefault((row["client"], row["release"]), [0, 0, 0, set(), 0])
        good = ("PASS",) if "stock" in row else MATCH  # client rows have the stock statuses
        if row["family"] == "handshake":
            good = (*good, "serve-offer")
        found[0] += sum(n for verdict, n in row["verdicts"].items() if verdict in good)
        found[1] += sum(row["verdicts"].values())
        found[2] += row.get("stock", {}).get("unavailable", 0)
        found[4] += row["verdicts"].get("UNCOMPARED", 0)
        if row["family"] != "handshake":
            found[3].update(row["n2c"])
    return "; ".join(
        f"{client} {release} v{matrix.ranges(versions) or '?'}: {good}/{total}"
        + (f" ({era} unavailable in the era)" if era else "")
        + (f" ({uncompared} not compared)" if uncompared else "")
        for (client, release), (good, total, era, versions, uncompared) in groups.items())


def render(report):
    cases = report["cases"]
    counts = Counter(case["status"] for case in cases)
    lines = ["Marrow relay compatibility. This report does not decide a release gate.",
             f"status: {report['status']}: "
             + ", ".join(f"{counts[s]} {s}" for s in ("pass", "fail", "unavailable", "missing"))
             + f", {len(report['rejected'])} rejected records"]
    if build := report["candidate"]:
        lines.append(f"build {build['digest']} (bin/marrow {build['files']['bin/marrow']})")
    lines += [f"harness {report['harness']['digest']}",
              "modes: run is the cardano-node contract, serve the Dingo contract", ""]
    for case in cases:
        line = f"{case['network']:16} {case['mode']:5} {case['status']:11}"
        if tip := case.get("tip"):
            line += (f" node {case['node']}, {case['chunks']} chunks, end {tip['era']} block "
                     f"{tip['block']} slot {tip['slot']} {tip['hash']}")
        if hosts := case.get("hosts"):
            line += f" [{', '.join(hosts)}]"
        lines.append(line.rstrip())
    if ran := [case for case in cases if case.get("rows")]:
        lines += ["", "checks passed/asked, by client release and negotiated version:"]
        lines += [f"  {case['network']} {case['mode']}: {passed(case['rows'])}" for case in ran]
        families = {}
        for case in ran:
            for row in case["rows"]:
                found = families.setdefault(row["client"], Counter())
                found[row["family"]] += sum(row["verdicts"].values())
        lines.append("families, all cases:")
        lines += [f"  {client}: " + ", ".join(f"{name} {n}" for name, n in found.items())
                  for client, found in families.items()]
    if failed := [case for case in cases if case["reasons"]]:
        lines += ["", "fail and unavailable:"]
        lines += [f"  {case['network']} {case['mode']}: {reason}"
                  for case in failed for reason in case["reasons"]]
    if rejected := report["rejected"]:
        lines += ["", "rejected records:"]
        lines += [f"  {entry['record']}: {entry['reason']}" for entry in rejected]
    limits = report["limits"]
    lines += ["", "limits:"]
    launch = {}
    for network, clients in limits["launch_clients"].items():
        for client in clients:
            launch.setdefault(client.rsplit("/", 1)[1], []).append(network)
    lines += [f"  launch client not run: {client} ({', '.join(networks)})"
              for client, networks in launch.items()]
    if limits["not_probed"]:
        lines.append(f"  not probed: {'; '.join(limits['not_probed'])}")
    for kind, text in (("absent", "absent"), ("data", "data")):
        lines += [f"  {network} {text}: {'; '.join(found)}"
                  for network, found in limits[kind].items()]
    lines.append(f"  {OUTSIDE}")
    return "\n".join(lines) + "\n"


def preflight(network, mode, source, chunks, capture, manifest):
    """Why this machine cannot run the case."""
    problems = [] if capture else ["tests/relay.py has no --client-report option"]
    if source is None and network not in reference.CARDANO_NETWORKS:
        problems.append(f"no --source {network}=DIR")
    elif source is not None:
        immutable = immutable_of(network, source)
        missing = [name for name in chunk_names(chunks) if not (immutable / name).is_file()]
        if missing:
            problems.append(f"{immutable} has no {missing[0]}")
    try:
        ogmios.binary(cache_root(), ogmios.OF_NETWORK[network], False)
        if mode == "serve" and network not in reference.CARDANO_NETWORKS:
            ogmios.binary(cache_root(), modern.OGMIOS, False)
            modern.cli_binary(cache_root(), manifest, False)
    except ogmios.ClientError as error:
        problems.append(str(error))
    return problems


def reusable(folder, manifest, current, build, network, source, chunks):
    """Whether the folder holds a verified pass with the same build, harness and prefix."""
    try:
        case = verify(folder / "record.json", manifest, current, build["digest"])
        return (case["status"] == "pass" and case["chunks"] == chunks and case["prefix"]
                == prefix_digests(immutable_of(network, source), chunks))
    except (Misbound, OSError, ValueError, KeyError, TypeError, IndexError):
        return False


def run_case(args, manifest, build, current, network, mode, capture):
    folder = args.out / network / mode
    folder.mkdir(parents=True, exist_ok=True)
    for name in (*RESULTS, "record.json"):  # no file of an earlier run can pass for this one
        (folder / name).unlink(missing_ok=True)
    source = args.source.get(network)
    chunks = args.chunks.get(network, reference.DEFAULT_CHUNKS[network])
    record = {"schema": CASE_SCHEMA, "network": network, "mode": mode, "run_id": uuid.uuid4().hex,
              "host": socket.gethostname(), "started": now(), "candidate": build,
              "harness": current, "profile": profile(manifest, network), "chunks": chunks,
              "source": None if source is None else str(source), "reference_status": None,
              "preflight": preflight(network, mode, source, chunks, capture, manifest)}
    if not record["preflight"]:
        command = [sys.executable, ROOT / "tools/reference/reference.py", "--network", network,
                   "--profile-release", "--chunks", str(chunks), "--timeout", str(args.timeout),
                   *(["--source", source] if source else []), "--",
                   sys.executable, Path(__file__).resolve(), "_case", "--folder", folder,
                   "--run-id", record["run_id"], "--binary", args.candidate / "bin/marrow",
                   "--mode", mode, "--timeout", str(args.timeout)]
        print(f"{network} {mode}: running, logs in {folder}", file=sys.stderr, flush=True)
        with open(folder / "reference.log", "wb") as log:
            record["reference_status"] = subprocess.run(
                command, stdout=log, stderr=subprocess.STDOUT).returncode
        if candidate(args.candidate) != build:
            record["preflight"] = ["the build files changed during the run"]
    seal(folder, record)
    return record


def run_passes(args):
    """The command of reference.py: record the reference, then run relay.py in its network."""
    env = os.environ
    info = load(Path(env["REFERENCE_READY"]))
    network, cli = info["profile"], Path(env["REFERENCE_CLI"])
    binaries = {"cardano-node": reference.sha256(cli.with_name("cardano-node")),
                "cardano-cli": reference.sha256(cli),
                "ogmios": reference.sha256(ogmios.binary(
                    cache_root(), ogmios.OF_NETWORK[network], False))}
    converted = needs_modern(network, args.mode, info["tip"])
    modern_binaries = None
    if converted:
        modern_binaries = {
            "cli": reference.sha256(modern.cli_binary(cache_root(), load(reference.MANIFEST), False)),
            "ogmios": reference.sha256(ogmios.binary(cache_root(), modern.OGMIOS, False))}
    save(args.folder / "reference.json", {
        "run_id": args.run_id, "network": network, "magic": info["magic"],
        "chunks": info["chunks"], "node": info["node"], "ledger": info["ledger"],
        "node_release": env["REFERENCE_NODE_RELEASE"], "tip": info["tip"], "binaries": binaries,
        "modern_binaries": modern_binaries,
        "prefix": prefix_digests(Path(env["REFERENCE_IMMUTABLE"]), info["chunks"])})
    libraries = f"{args.binary.parents[1] / 'lib'}:{env.get('LD_LIBRARY_PATH', '')}".rstrip(":")
    settings = dict(env, LD_LIBRARY_PATH=libraries, PYTHONDONTWRITEBYTECODE="1")
    passes = {}
    for name, flags in PASSES.items():
        if converted and name == "clients":
            flags += ("--modern-clients", "--modern-report", "modern.json")
        command = [sys.executable, ROOT / "tests/relay.py", args.binary, "--mode", args.mode,
                   "--timeout", str(args.timeout),
                   *(args.folder / flag if flag.endswith(".json") else flag for flag in flags)]
        started = time.monotonic()
        with open(args.folder / f"{name}.log", "wb") as log:
            status = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT,
                                    env=settings).returncode
        passes[name] = {"status": status, "seconds": round(time.monotonic() - started, 1)}
        save(args.folder / "passes.json", passes)
    return 1 if any(done["status"] for done in passes.values()) else 0


def run(args):
    manifest = load(reference.MANIFEST)
    build, current = candidate(args.candidate), harness()
    capture = "--client-report" in subprocess.run(
        [sys.executable, ROOT / "tests/relay.py", "--help"], capture_output=True, text=True,
        check=True).stdout
    statuses = []
    for network in args.network:
        for mode in args.mode:
            folder = args.out / network / mode
            source = args.source.get(network)
            chunks = args.chunks.get(network, reference.DEFAULT_CHUNKS[network])
            if args.resume and reusable(folder, manifest, current, build, network, source, chunks):
                status, reasons = "pass", ["reused: the same build, harness and prefix"]
            else:
                record = run_case(args, manifest, build, current, network, mode, capture)
                status, reasons = record["status"], record["reasons"]
            statuses.append(status)
            print(f"{network} {mode}: {status}", flush=True)
            for reason in reasons:
                print(f"  {reason}", flush=True)
    return 1 if "fail" in statuses else 2 if "unavailable" in statuses else 0


def report(args):
    expected = candidate(args.candidate)["digest"] if args.candidate else args.candidate_digest
    result = merge(args.folders, expected)
    args.out.mkdir(parents=True, exist_ok=True)
    text = render(result)
    save(args.out / "report.json", result)
    save(args.out / "report.txt", text)
    print(text, end="")
    return EXIT[result["status"]]


def network_value(kind):
    def parse(text):
        name, equals, value = text.partition("=")
        if not equals or name not in NETWORKS:
            raise argparse.ArgumentTypeError(f"not NETWORK=VALUE: {text}")
        return name, kind(value)

    return parse


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True, metavar="run|report")
    running = commands.add_parser("run", help="run cases and record them")
    running.add_argument("--candidate", required=True, type=Path, help="the build to qualify")
    running.add_argument("--out", required=True, type=Path, help="records, outside the worktree")
    running.add_argument("--network", action="append", choices=NETWORKS, default=[])
    running.add_argument("--mode", action="append", choices=MODES, default=[])
    running.add_argument("--source", action="append", default=[], metavar="NETWORK=DIR",
                         type=network_value(lambda text: Path(text).resolve()),
                         help="closed ImmutableDB of the network, or its database folder")
    running.add_argument("--chunks", action="append", default=[], metavar="NETWORK=N",
                         type=network_value(int), help="default: that of reference.py")
    running.add_argument("--timeout", type=int, default=600,
                         help="seconds for readiness and each sync")
    running.add_argument("--resume", action="store_true")
    merging = commands.add_parser("report", help="merge records into report.json and .txt")
    merging.add_argument("folders", nargs="+", type=Path, metavar="DIR")
    merging.add_argument("--out", required=True, type=Path, help="outside the worktree")
    build = merging.add_mutually_exclusive_group()
    build.add_argument("--candidate", type=Path)
    build.add_argument("--candidate-digest")
    inner = commands.add_parser("_case")  # the COMMAND of reference.py
    inner.add_argument("--folder", type=Path, required=True)
    inner.add_argument("--run-id", required=True)
    inner.add_argument("--binary", type=Path, required=True)
    inner.add_argument("--mode", choices=MODES, required=True)
    inner.add_argument("--timeout", type=int, required=True)
    args = parser.parse_args(argv)
    if args.command == "_case":
        return args
    args.out = args.out.resolve()
    if args.out.is_relative_to(ROOT):
        parser.error("--out must be outside the worktree")
    if args.command == "run":
        args.candidate = args.candidate.resolve()
        args.network = list(dict.fromkeys(args.network)) or list(NETWORKS)
        args.mode = list(dict.fromkeys(args.mode)) or list(MODES)
        for option, pairs in (("--source", args.source), ("--chunks", args.chunks)):
            if stray := [name for name, _ in pairs if name not in args.network]:
                parser.error(f"{option} names {stray[0]}, which does not run")
        args.source, args.chunks = dict(args.source), dict(args.chunks)
        if any(count < 1 for count in args.chunks.values()):
            parser.error("--chunks must be at least 1")
    return args


def main(argv):
    args = parse_args(argv)
    if args.command == "_case":
        try:
            return run_passes(args)
        except Exception:  # not a Marrow result: the case is unavailable
            traceback.print_exc()
            return 2
    try:
        return run(args) if args.command == "run" else report(args)
    except Misbound as error:
        print(f"qualify: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
