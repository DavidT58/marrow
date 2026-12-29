#!/usr/bin/env python3
"""Follow a fixed stock chain through its first era boundary, then resume at the tip."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def run(marrow, reference, directory, network, *extra, expect=0):
    address = f"{reference['host']}:{reference['port']}"
    command = [marrow, "follow", "--network", network, "--peer", address,
               "--database-path", directory, *extra]
    proc = subprocess.run(command, capture_output=True, text=True, timeout=300)
    if proc.returncode != expect:
        raise AssertionError(f"{command} returned {proc.returncode}: {proc.stderr}")
    return json.loads(proc.stdout) if not expect else proc.stderr


def compare(marrow, source, database, network, expect=0):
    command = [marrow, "compare", source, "--database-path", database, "--network", network]
    proc = subprocess.run(command, capture_output=True, text=True, timeout=120)
    assert proc.returncode == expect, (command, proc.stderr, proc.stdout)
    return json.loads(proc.stdout) if not expect else proc.stderr


def exercise(marrow, directory):
    ref = json.loads(Path(os.environ["REFERENCE_READY"]).read_text())
    assert ref["host"] == "127.0.0.1"
    name = ref["profile"]
    other = "vector-testnet" if name == "vector-mainnet" else "vector-mainnet"
    base = Path(directory)
    # Prime testnet has its own magic. The other peers must be distinguished by origin.
    wrong = run(marrow, ref, base / "other", other, "--max-blocks", "1", expect=1)
    refusal = "WrongGenesis" if ref["magic"] == 764824073 else "refusal"
    assert refusal in wrong, wrong
    db = base / "download"
    assert "positive" in run(marrow, ref, db, name, "--max-blocks", "0", expect=2)
    immutable = Path(os.environ["REFERENCE_IMMUTABLE"])
    batch = min(257, (immutable / "00000.secondary").stat().st_size // (2 * 56))
    start = run(marrow, ref, db, name, "--max-blocks", str(batch))
    assert start["state"] == "downloaded" and start["received"] == start["height"] == batch, start
    assert start["intersection"] is None
    assert "DifferentLength" in compare(marrow, immutable, db, name, expect=1)
    with (immutable / "00000.secondary").open("rb") as records:
        records.seek((batch - 1) * 56 + 16)
        assert start["tip"]["hash"] == records.read(32).hex()
    assert "refused" in run(marrow, ref, db, other, expect=1)
    end = run(marrow, ref, db, name)
    assert end["intersection"] == {key: start["tip"][key] for key in ("slot", "hash")}, end
    assert end["tip"] == {key: ref["tip"][key] for key in ("slot", "hash", "block")}, end
    height = sum((immutable / f"{i:05}.secondary").stat().st_size // 56 for i in range(ref["chunks"]))
    assert end["height"] == height and end["received"] == height - batch, end
    resumed = run(marrow, ref, db, name)
    assert resumed["received"] == 0 and resumed["tip"] == end["tip"], resumed
    match = compare(marrow, immutable, db, name)
    assert match["state"] == "matched" and match["height"] == height and match["tip"] == end["tip"], match
    print(f"{name}: {height} byte-identical blocks, tip {end['tip']}, two restarts, both cross-network refusals passed")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="marrow-follow-") as work:
        exercise(sys.argv[1], work)
