#!/usr/bin/env python3
"""Check Marrow's import and handover using an isolated reference peer."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from follow import compare, run


def load(binary, network, source, db, *args, status=0):
    p = subprocess.run([binary, "load", source, "--network", network, "--data-dir", db, *args],
                       text=True, capture_output=True, timeout=60)
    assert p.returncode == status, (p.returncode, p.stderr, p.stdout)
    return json.loads(p.stdout) if not status else p.stderr


def signature(directory):
    items = {}
    for f in directory.iterdir():
        if f.is_file():
            with f.open("rb") as stream:
                items[f.name] = (f.stat().st_mtime_ns, hashlib.file_digest(stream, "sha256").digest())
    return items


def exercise(binary, work):
    ref = json.loads(Path(os.environ["REFERENCE_READY"]).read_text())
    assert ref["host"] == "127.0.0.1"
    src = Path(os.environ["REFERENCE_IMMUTABLE"])
    name = ref["profile"]
    old = signature(src)
    sliced = work / "prefix"
    sliced.mkdir()
    for ext in ("chunk", "primary", "secondary"):
        shutil.copyfile(src / f"00000.{ext}", sliced / f"00000.{ext}")
    db = work / "import"
    a = load(binary, name, sliced, db, "--max-blocks", "129")
    assert a["height"] == a["received"] == 129 and a["version"] is None, a
    b = load(binary, name, sliced, db)
    assert b["height"] == (sliced / "00000.secondary").stat().st_size // 56, b
    assert b["received"] == b["height"] - 129 and b["intersection"]["hash"] == a["tip"]["hash"], b
    c = run(binary, ref, db, name)
    assert c["intersection"]["hash"] == b["tip"]["hash"], c
    assert c["tip"]["hash"] == ref["tip"]["hash"], c
    imported = load(binary, name, src, work / "full")
    assert imported["tip"] == c["tip"] and imported["height"] == c["height"], imported
    assert compare(binary, src, db, name)["height"] == imported["height"]
    assert "DifferentLength" in compare(binary, sliced, db, name, expect=1)
    assert "no database" in compare(binary, src, work / "missing", name, expect=1)
    assert not (work / "missing").exists()
    assert load(binary, name, src, db)["received"] == 0
    assert signature(src) == old, "reference history changed"

    secondary = sliced / "00000.secondary"
    original = secondary.read_bytes()
    changed = bytearray(original)
    changed[16] ^= 1  # the index lies about the first header; every CRC still matches
    secondary.write_bytes(changed)
    damaged = work / "damaged"
    assert "Index" in load(binary, name, sliced, damaged, status=1)
    secondary.write_bytes(original[:-1])
    assert "SecondaryLength" in load(binary, name, sliced, damaged, status=1)
    secondary.unlink()
    assert "Missing" in load(binary, name, sliced, damaged, status=1)
    secondary.write_bytes(original)
    assert load(binary, name, sliced, damaged, "--max-blocks", "1")["height"] == 1
    print(f"{name}: {imported['height']} immutable blocks, restart, peer handover and damage checks passed")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="marrow-load-") as tmp:
        exercise(sys.argv[1], Path(tmp))
