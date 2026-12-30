#!/usr/bin/env python3
"""Coverage matrix of the Ogmios and Blockfrost routes over captures of sample.py.

    coverage.py [LABEL=]DIR... [--out FILE] [--cache DIR] [--server-binary FILE]
                [--require cases] [--require answers]

Each DIR holds samples.jsonl, cases.json and run.json of one sample.py run. LABEL, by default the
folder name, names it in the output. contracts.py checks every sample again; a grade.json is
ignored. Each answer of a route counts as one of

    answer        a successful answer that passes the checks
    error         a refused request or another error answer that passes the checks
    not_found     a 404 answer that passes the checks
    wrong         an answer with findings
    server_error  an unexpected 5xx

and each request plan that has no answer as `skipped` or `failed`. Over all captures and in each
capture, a route is

    answered      with an answer, and nothing wrong, 5xx or failed
    errors-only   with only errors and 404 answers
    failing       with something wrong, 5xx or failed, and nothing valid
    mixed         with both
    unexercised   with nothing but possibly skips

and a case is satisfied, failed, mixed (over captures) or unexercised. These are schema and case
expectation checks of recorded answers, not value parity with the ledger or another server.

--server-binary requires each lab run to record that executable's SHA-256. --require cases
requires all current named cases with their fixed expectations. --require answers requires a
successful result on every included route. A refusal alone does not meet this last condition.
--out writes the JSON report. Exit status: 0 pass, 1 a failed check or request, 2 incomplete
evidence or a usage or input error.
"""
import argparse
from collections import Counter, defaultdict, namedtuple
import json
from pathlib import Path
import re
import sys

import contracts
import sample

SCHEMA = "marrow-api-coverage/1"
BASIS = "schema and case expectation checks of recorded answers; not value parity"
FILES = ("samples.jsonl", "cases.json", "run.json")
LABEL = re.compile(r"[A-Za-z0-9_.-]+")
HTTP_ROUTES = ("GET /health", "GET /metrics")
ROUTE_STATES = ("answered", "errors-only", "mixed", "failing", "unexercised")
CASE_STATES = ("satisfied", "failed", "mixed", "unexercised")
# Case expectations that do not depend on the captured chain values.
FIXED_EXPECTATIONS = ("status", "outcome", "code", "items", "max_items")

Capture = namedtuple("Capture", "label cases run lines digests")
Graded = namedtuple("Graded", "counts states findings excluded unattributed")


def read_capture(argument, pins):
    label, equals, folder = argument.partition("=")
    if not (equals and LABEL.fullmatch(label)):
        folder, label = argument, Path(argument).resolve().name
    if not LABEL.fullmatch(label):
        raise contracts.Failure(f"give LABEL=DIR for {argument}: a label has only letters, "
                                "digits, '.', '_' and '-'")
    data = {name: Path(folder, name).read_bytes() for name in FILES}
    cases, run = json.loads(data["cases.json"]), json.loads(data["run.json"])
    if not (isinstance(cases, dict) and cases.get("schema") == contracts.CASES_SCHEMA
            and isinstance(cases.get("cases"), list) and isinstance(cases.get("unfilled"), dict)):
        raise contracts.Failure(f"{label}: cases.json is not the output of `contracts.py cases`")
    if cases.get("sources") != pins["sources"]:
        raise contracts.Failure(f"{label}: cases.json was made for other pins than pins.json")
    if len({case["id"] for case in cases["cases"]}) != len(cases["cases"]):
        raise contracts.Failure(f"{label}: cases.json repeats a case id")
    if any(not case.get("steps") for case in cases["cases"]):
        raise contracts.Failure(f"{label}: a case has no steps")
    if not (isinstance(run, dict) and run.get("schema") == sample.RUN_SCHEMA and all(
            isinstance(run.get(key), list) and all(
                isinstance(item, dict) and isinstance(item.get("id"), str)
                and isinstance(item.get("reason"), str) for item in run[key])
            for key in ("skipped", "failed"))):
        raise contracts.Failure(f"{label}: run.json is not the output of `sample.py`")
    if "server_sha256" in run and not re.fullmatch(r"[0-9a-f]{64}", str(run["server_sha256"])):
        raise contracts.Failure(f"{label}: invalid server_sha256")
    lines = [(number, line) for number, line in
             enumerate(data["samples.jsonl"].decode().splitlines(), 1) if line.strip()]
    if run.get("samples") != len(lines):
        raise contracts.Failure(f"{label}: run.json counts {run.get('samples')} samples, "
                                f"samples.jsonl has {len(lines)}")
    if len({line for _, line in lines}) != len(lines):
        raise contracts.Failure(f"{label}: samples.jsonl repeats a line")
    return Capture(label, cases, run, lines, {n: contracts.sha256(d) for n, d in data.items()})


def refuse_repeats(captures):
    """Two captures of one label or one run would count the same answers twice."""
    labels, runs = set(), {}
    for capture in captures:
        if capture.label in labels:
            raise contracts.Failure(f"two captures are named {capture.label}: give LABEL=DIR")
        labels.add(capture.label)
        run = capture.digests["samples.jsonl"] if capture.lines else tuple(capture.digests.values())
        if run in runs:
            raise contracts.Failure(f"{runs[run]} and {capture.label} are the same capture")
        runs[run] = capture.label


def planned(pins, ogmios, blockfrost):
    """The route and steps of every plan, and the current named cases."""
    full = {name: kind() for name, kind in (contracts.VALUE_TYPES | sample.EXTRA_TYPES).items()}
    cases = contracts.build_cases(pins, blockfrost,
                                  {name: full[name] for name in contracts.VALUE_TYPES})
    plans = {case["id"]: (case["api"], case["entry"], case["steps"]) for case in cases["cases"]}
    for values in ({}, full):
        for api, make, spec in (("ogmios", sample.ogmios_plans, ogmios),
                                ("blockfrost", sample.blockfrost_plans, blockfrost)):
            for plan_id, entry, _, steps, _, _ in make(spec, values):
                plans[plan_id] = api, entry, steps
    return plans, cases["cases"]


def step_route(step, entry):
    """The route of a step: its JSON-RPC method, else the entry of its plan."""
    request = step.get("request")
    method = request.get("method") if isinstance(request, dict) else None
    return method if isinstance(method, str) else entry


def grade(capture, ogmios, blockfrost, plans, routes):
    """Check one capture. Counts are by (api, route); the route None is no route of the node."""
    counts, steps, findings, excluded = defaultdict(Counter), {}, [], Counter()
    unattributed = []
    cases = {case["id"]: case for case in capture.cases["cases"]}
    plans = plans | {i: (c["api"], c["entry"], c["steps"]) for i, c in cases.items()}

    def count(api, route, kind):
        counts[api, route if route in routes[api] else None][kind] += 1

    seen = set()
    for number, line in capture.lines:
        label, duplicates = f"{capture.label}:{number}", []
        try:
            record = contracts.parse(line, duplicates)
            if not isinstance(record, dict):
                raise contracts.Failure("a sample is a JSON object")
            case_id, step = record.get("case"), record.get("step", 0)
            report = contracts.check(ogmios, blockfrost, [(label, record, duplicates)],
                                     {"cases": [cases[case_id]] if case_id in cases else []})
        except (contracts.Failure, ValueError, TypeError, KeyError) as error:
            findings.append({"sample": label, "entry": None, "kind": "input", "path": "$",
                             "detail": str(error)})
            continue
        if case_id is not None:
            if (case_id, step) in seen:
                raise contracts.Failure(f"{label}: a second sample of case {case_id} step {step}")
            seen.add((case_id, step))
        found = report["findings"]
        findings += found
        if report["cases"]["satisfied"] or report["cases"]["failed"]:
            steps[case_id, step] = not found
        if report["excluded_samples"]:
            excluded.update(report["excluded_samples"])
            continue
        api, status = record["api"], record.get("status")
        entry = next((e for e, v in report[api].items() if v["status"] != "unsampled"), None)
        if found:
            kind = "server_error" if (status or 0) >= 500 else "wrong"
        elif entry and report[api][entry].get("result") and (status or 200) < 400:
            kind = "answer"
        else:  # a valid error answer; /health 500 of a disconnected server is one
            kind = "not_found" if status == 404 else "error"
        count(api, entry, kind)

    for item in capture.run["skipped"]:
        plan_id, one_step, number = item["id"].partition("#")
        if plan_id not in plans:
            unattributed.append(item["id"])
            continue
        api, entry, plan_steps = plans[plan_id]
        if one_step:
            plan_steps = plan_steps[int(number):int(number) + 1]
        for route in dict.fromkeys(step_route(s, entry) for s in plan_steps) or [entry]:
            if route not in contracts.OGMIOS_EXCLUDED:
                count(api, route, "skipped")
    for item in capture.run["failed"]:
        if item["id"] not in plans:
            unattributed.append(item["id"])
            continue
        api, entry, _ = plans[item["id"]]
        unanswered = None
        if case := cases.get(item["id"]):
            unanswered = next((s for n, s in enumerate(case["steps"])
                               if (item["id"], n) not in steps), None)
        count(api, step_route(unanswered, entry) if unanswered else entry, "failed")

    failed = {item["id"] for item in capture.run["failed"]}
    states = {}
    for case_id, case in cases.items():
        answered = [steps.get((case_id, n)) for n in range(len(case["steps"]))]
        states[case_id] = ("failed" if False in answered or case_id in failed else
                           "satisfied" if all(answered) else "unexercised")
    states |= dict.fromkeys(capture.cases["unfilled"], "unexercised")
    return Graded(counts, states, findings, excluded, unattributed)


def route_status(counts):
    bad = counts["wrong"] + counts["server_error"] + counts["failed"]
    good = counts["answer"] + counts["error"] + counts["not_found"]
    if bad:
        return "mixed" if good else "failing"
    return "answered" if counts["answer"] else "errors-only" if good else "unexercised"


def case_status(states):
    found = set(states)
    if "failed" in found:
        return "mixed" if "satisfied" in found else "failed"
    return "satisfied" if "satisfied" in found else "unexercised"


def fixed(case):
    return (case["api"], case["entry"], case["transport"],
            tuple((step_route(step, case["entry"]),
                   *(step["expect"].get(k) for k in FIXED_EXPECTATIONS)) for step in case["steps"]))


def coverage(pins, ogmios, blockfrost, captures, require=()):
    methods = [m for m in ogmios.requests if m not in contracts.OGMIOS_EXCLUDED]
    operations = [k for k in blockfrost.operations if not blockfrost.excluded(k)]
    tables = {"ogmios": ("ogmios", methods), "ogmios_http": ("ogmios", HTTP_ROUTES),
              "blockfrost": ("blockfrost", operations)}
    routes = {"ogmios": {*methods, *HTTP_ROUTES}, "blockfrost": set(operations)}
    plans, current = planned(pins, ogmios, blockfrost)
    graded = {c.label: grade(c, ogmios, blockfrost, plans, routes) for c in captures}

    matrix, totals, by_capture = {}, {}, {label: {} for label in graded}
    for table, (api, names) in tables.items():
        rows = {}
        for name in names:
            cells = {label: g.counts.get((api, name), Counter()) for label, g in graded.items()}
            rows[name] = {"status": route_status(sum(cells.values(), Counter())),
                          "captures": {label: {"status": route_status(cell), **cell}
                                       for label, cell in cells.items()}}
        matrix[table] = rows
        totals[table] = Counter(row["status"] for row in rows.values())
        for label in graded:
            by_capture[label][table] = Counter(row["captures"][label]["status"]
                                               for row in rows.values())

    states = defaultdict(dict)
    for label, g in graded.items():
        for case_id, state in g.states.items():
            states[case_id][label] = state
    entries, expected = {}, defaultdict(set)
    for case in (case for c in captures for case in c.cases["cases"]):
        entries[case["id"]] = case["entry"]
        expected[case["id"]].add(fixed(case))
    judged = {case_id: case_status(found.values()) for case_id, found in states.items()}
    cases = {"totals": Counter(judged.values()), "not_satisfied": {
        case_id: {"entry": entries.get(case_id, plans.get(case_id, (None, None))[1]),
                  "status": status, "captures": states[case_id]}
        for case_id, status in judged.items() if status != "satisfied"},
        "expectations_differ": sorted(i for i, found in expected.items() if len(found) > 1)}

    unverified = []
    if "cases" in require:
        for case in current:
            name = case["id"]
            if judged.get(name) != "satisfied" or expected[name] != {fixed(case)}:
                unverified.append(f"case {name}")
    if "answers" in require:
        unverified.extend(f"{table} {name}" for table, rows in matrix.items()
                          for name, row in rows.items() if row["status"] != "answered")
    summaries = {c.label: {
        "files": c.digests, "samples": len(c.lines),
        "server_sha256": c.run.get("server_sha256"),
        "findings": len(graded[c.label].findings),
        "skipped": Counter(item["reason"] for item in c.run["skipped"]),
        "failed": c.run["failed"], "unattributed": graded[c.label].unattributed,
        "unrouted": {api: cell for api in routes
                     if (cell := graded[c.label].counts.get((api, None)))},
        "excluded": graded[c.label].excluded, "routes": by_capture[c.label],
        "cases": Counter(graded[c.label].states.values())} for c in captures}
    findings = [f for g in graded.values() for f in g.findings]
    return {"schema": SCHEMA, "basis": BASIS, "sources": pins["sources"], "captures": summaries,
            "totals": totals, "routes": matrix, "cases": cases, "findings": findings,
            "require": sorted(set(require)), "unverified": unverified,
            "verdict": ("fail" if findings or any(c.run["failed"] for c in captures)
                        else "unproven" if unverified else "pass")}


def summary(report):
    lines = [f"captures: {len(report['captures'])}; {report['basis']}"]
    lines += [f"  {label}: {c['samples']} samples, {c['findings']} findings, "
              f"{sum(c['skipped'].values())} skipped, {len(c['failed'])} failed requests"
              for label, c in report["captures"].items()]
    for label, capture in report["captures"].items():
        if digest := capture["server_sha256"]:
            lines.append(f"  {label}: server {digest}")
    lines.append(f"{'routes':<12}" + "".join(f"{table:>13}" for table in report["totals"]))
    lines += [f"{state:<12}" + "".join(f"{seen[state]:>13}" for seen in report["totals"].values())
              for state in ROUTE_STATES]
    lines.append("cases: " + ", ".join(f"{report['cases']['totals'][s]} {s}" for s in CASE_STATES))
    if differ := report["cases"]["expectations_differ"]:
        lines.append(f"captures expect other outcomes for {len(differ)} cases: they come from "
                     "other versions of the cases (see cases.expectations_differ)")
    bad = [(name, row) for rows in report["routes"].values() for name, row in rows.items()
           if row["status"] in ("mixed", "failing")]
    if bad:
        lines.append("failing and mixed routes:")
    for name, row in bad:
        cells = "; ".join(
            f"{label}: " + " ".join(f"{k}={v}" for k, v in sorted(cell.items()) if k != "status")
            for label, cell in row["captures"].items() if len(cell) > 1)
        lines.append(f"  {name}: {row['status']} ({cells})")
    if missing := report["unverified"]:
        lines.append(f"unverified: {len(missing)} ({', '.join(missing[:5])})")
    lines.append(f"verdict: {report['verdict']}")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.partition("\n")[0], epilog=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("captures", nargs="+", metavar="[LABEL=]DIR")
    parser.add_argument("--out", help="file of the JSON report")
    parser.add_argument("--cache", help="folder of the pinned documents")
    parser.add_argument("--server-binary", type=Path)
    parser.add_argument("--require", action="append", choices=("cases", "answers"), default=[])
    args = parser.parse_args(argv)
    try:
        pins = contracts.load_pins()
        ogmios, blockfrost = contracts.load(contracts.cache_root(args.cache), pins)
        captures = sorted((read_capture(a, pins) for a in args.captures), key=lambda c: c.label)
        refuse_repeats(captures)
        if args.server_binary:
            digest = sample.executable_digest(args.server_binary)
            for capture in captures:
                if capture.run.get("server_sha256") != digest:
                    raise contracts.Failure(f"{capture.label}: missing or different server digest")
        report = coverage(pins, ogmios, blockfrost, captures, args.require)
        if args.out:
            contracts.emit(report, args.out)
    except (contracts.Failure, OSError, ValueError) as error:
        print(f"coverage: {error}", file=sys.stderr)
        return 2
    print(summary(report))
    return {"pass": 0, "fail": 1, "unproven": 2}[report["verdict"]]


if __name__ == "__main__":
    sys.exit(main())
