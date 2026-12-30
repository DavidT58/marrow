#!/usr/bin/env python3
"""Check the built `plutuscheck` proof executable against the reference vectors.

usage: LD_LIBRARY_PATH=pkg/plutus/lib:$LD_LIBRARY_PATH python3 tests/plutus.py BINARY

Run from the repository root. The harness checks each printed result itself, then
changes one reference unit and one reference verdict in a copy of the vectors: the
executable must report exactly those two and exit 1, so its own exit status is
meaningful on its own.
"""

import json
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

VECTORS = Path("fixtures/plutus/vectors.json")
# The one unbounded script must stop at its deadline, long before this.
PROCESS_TIMEOUT_S = 300
# Refusals and local faults report no consumed units.
NO_UNITS = {"Status.MissingCostModel", "Status.Interrupted", "Status.MalformedInput",
            "Status.EngineFault", "MalformedArgument"}


def mismatch(run, result):
    """Why a result differs from the reference, or None."""
    used = [result["cpu"], result["memory"]]
    if result["script"] != run["script"]:
        return f"result for {result['script']}"
    if result["status"] != run["status"]:
        return f"status {result['status']}, want {run['status']}"
    if run["used"] and used != run["used"]:
        return f"units {used}, reference {run['used']}"
    exhausted = run["status"] == "Status.BudgetExhausted"
    if exhausted and used[0] <= run["cpu"] and used[1] <= run["memory"]:
        return f"exhausted with units {used} within the limit"
    if run["status"] in NO_UNITS and used != [0, 0]:
        return f"units {used} for an evaluation that did not complete"
    return None


def evaluate(binary, path, status):
    proc = subprocess.run([binary, str(path)], capture_output=True, text=True,
                          timeout=PROCESS_TIMEOUT_S)
    if proc.returncode != status:
        raise SystemExit(f"plutus: exit status {proc.returncode}, want {status}:\n"
                         f"{proc.stdout}{proc.stderr}")
    return [json.loads(line) for line in proc.stdout.splitlines()]


def verdict_mismatch(check, result):
    """Why an admission verdict differs from the reference, or None."""
    want = (check["script"], check["protocol_major"], check["status"])
    got = (result["script"], result["protocol_major"], result["status"])
    return None if got == want else f"got {got}, want {want}"


def main():
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    vectors = json.loads(VECTORS.read_text())
    runs, checks = vectors["runs"], vectors["checks"]
    results = evaluate(sys.argv[1], VECTORS, 0)
    if len(results) != len(runs) + len(checks):
        raise SystemExit(f"plutus: {len(results)} results for {len(runs)} runs "
                         f"and {len(checks)} checks")
    failures = [
        f"{run['script']} cpu={run['cpu']} memory={run['memory']}: {reason}"
        for run, result in zip(runs, results)
        if (reason := mismatch(run, result))
    ]
    failures += [
        f"{check['script']} protocol {check['protocol_major']}: {reason}"
        for check, result in zip(checks, results[len(runs):])
        if (reason := verdict_mismatch(check, result))
    ]
    if failures:
        raise SystemExit("\n".join(failures))

    changed = next(i for i, run in enumerate(runs) if run["used"])
    runs[changed]["used"][1] += 1
    checks[0]["status"] = "ScriptCheck.Undecided"
    with tempfile.NamedTemporaryFile("w", suffix=".json") as copy:
        json.dump(vectors, copy)
        copy.flush()
        reported = [i for i, result in enumerate(evaluate(sys.argv[1], copy.name, 1))
                    if not result["matches"]]
    if reported != [changed, len(runs)]:
        raise SystemExit(f"plutus: changed references were reported at results {reported}, "
                         f"want [{changed}, {len(runs)}]")

    basis = Counter(entry["basis"] for entry in runs + checks)
    print(f"plutus: {len(runs)} runs and {len(checks)} checks of {len(vectors['scripts'])} "
          f"scripts match ({basis['node']} node-recorded, {basis['derived']} derived, "
          f"{basis['contract']} contract)")


if __name__ == "__main__":
    main()
