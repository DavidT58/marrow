#!/usr/bin/env python3
"""Check the built `plutuscheck` proof executable against the reference vectors.

usage: LD_LIBRARY_PATH=pkg/plutus/lib:$LD_LIBRARY_PATH python3 tests/plutus.py BINARY

Run from the repository root. The harness checks each printed result itself, then
changes one reference unit in a copy of the vectors: the executable must report
exactly that run and exit 1, so its own exit status is meaningful on its own.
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


def main():
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    vectors = json.loads(VECTORS.read_text())
    runs = vectors["runs"]
    results = evaluate(sys.argv[1], VECTORS, 0)
    if len(results) != len(runs):
        raise SystemExit(f"plutus: {len(results)} results for {len(runs)} runs")
    failures = [
        f"{run['script']} cpu={run['cpu']} memory={run['memory']}: {reason}"
        for run, result in zip(runs, results)
        if (reason := mismatch(run, result))
    ]
    if failures:
        raise SystemExit("\n".join(failures))

    changed = next(i for i, run in enumerate(runs) if run["used"])
    runs[changed]["used"][1] += 1
    with tempfile.NamedTemporaryFile("w", suffix=".json") as copy:
        json.dump(vectors, copy)
        copy.flush()
        reported = [i for i, result in enumerate(evaluate(sys.argv[1], copy.name, 1))
                    if not result["matches"]]
    if reported != [changed]:
        raise SystemExit(f"plutus: a changed reference was reported at runs {reported}, "
                         f"want [{changed}]")

    basis = Counter(run["basis"] for run in runs)
    print(f"plutus: {len(runs)} runs of {len(vectors['scripts'])} scripts match "
          f"({basis['node']} node-recorded, {basis['derived']} derived, "
          f"{basis['contract']} contract)")


if __name__ == "__main__":
    main()
