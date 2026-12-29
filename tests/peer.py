#!/usr/bin/env python3
"""Check `marrow ping` against the isolated stock node from tools/reference."""
import json
import os
from pathlib import Path
import subprocess
import sys


def probe(marrow, addr, magic):
    return subprocess.run([marrow, "ping", addr, str(magic)], text=True, capture_output=True, timeout=20)


def main(marrow):
    ref = json.loads(Path(os.environ["REFERENCE_READY"]).read_text())
    assert ref["host"] == "127.0.0.1"
    addr = f"{ref['host']}:{ref['port']}"
    ok = probe(marrow, addr, ref["magic"])
    assert ok.returncode == 0, ok.stderr
    reply = json.loads(ok.stdout)
    assert reply["tip"] == {k: ref["tip"][k] for k in ("slot", "block", "hash")}, reply
    assert reply["version"] == ref["node_to_node_version"], reply
    assert 0 <= reply["rtt_us"] < 30_000_000, reply
    wrong = probe(marrow, addr, ref["magic"] ^ 1)
    assert wrong.returncode == 1 and "Refused" in wrong.stderr, wrong
    for bad in (probe(marrow, addr, "4294967296"), probe(marrow, "127.0.0.1:65536", 1)):
        assert bad.returncode == 2 and not bad.stdout, bad
    print(f"peer: {ref['profile']} v{reply['version']} tip {reply['tip']['hash']}, wrong magic refused")


if __name__ == "__main__":
    main(sys.argv[1])
