"""Code and pins to match before combining private relay measurements."""
from pathlib import Path

import reference

ROOT = Path(__file__).resolve().parents[2]
COMMON = ("tools/reference/labfiles.py", "tools/reference/reference.py", "tools/reference/prefixes.json",
          "fixtures/profiles/manifest.json", "tools/state/n2c.py", "tools/state/utxo.py")
SYNC = (*COMMON, "tools/sync/bench.py", "tools/sync/bridge.py", "tools/sync/remote.py",
        "tools/sync/nodes.py", "tools/sync/probe.py", "tools/sync/report.py", "tools/clients/minicbor.py")
MIGRATION = (*COMMON, "tools/migration/rehearse.py", "tools/release/smoke.py", "tests/operator_contract.py",
             "tests/relay.py", "tools/cluster/peers.py", "tools/reference/labclock.c", "fixtures/operator/apex.json")


def hashes(paths):
    return {name: reference.sha256(ROOT / name) for name in paths}
