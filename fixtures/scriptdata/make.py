#!/usr/bin/env python3
"""Rebuild vectors.json, the public vectors of pkg/scriptdata. Review the diff after a run.

    python3 fixtures/scriptdata/make.py

"data" holds the `CBOR.DataStability` pairs of plutus 261766ad1d582bce8c86bad1af7a3b0e5355b21c:
one Data object with definite lists, as older releases wrote it, and in the current form.

"contexts" holds the script context tests of gouroboros v0.229.0 (the release that dingo v0.103.3
uses, Apache-2.0), ledger/common/script/context_test.go: a transaction, the outputs that its inputs
name, and the whole ScriptContext. The V3 cases are those of the Aiken `script_context` tests, which
were generated with the Haskell ledger; the V1 and V2 cases are gouroboros variants of them.
"""

import json
import pathlib
import re
import urllib.request

PLUTUS = "261766ad1d582bce8c86bad1af7a3b0e5355b21c"
GOUROBOROS = "v0.229.0"
STABILITY = (
    "https://raw.githubusercontent.com/IntersectMBO/plutus/"
    f"{PLUTUS}/plutus-core/plutus-core/test/CBOR/DataStability.hs"
)
CONTEXTS = (
    "https://raw.githubusercontent.com/blinklabs-io/gouroboros/"
    f"{GOUROBOROS}/ledger/common/script/context_test.go"
)


def fetch(url):
    with urllib.request.urlopen(url, timeout=60) as response:
        return response.read().decode()


def stability(source):
    body = source[source.index("testData =") :]
    found = re.findall(r'\(\s*"([^"]+)"\s*,\s*"([0-9a-f]+)"\s*,\s*"([0-9a-f]+)"', body)
    return [{"name": n, "definite": a, "canonical": b} for n, a, b in found]


def field(entry, name):
    """The Go string value of `name`: raw or quoted literals joined with `+`."""
    match = re.search(rf'{name}:\s+((?:(?:`[^`]*`|"[^"]*")\s*(?:\+\s*)?)+)', entry)
    return "".join(a or b for a, b in re.findall(r'`([^`]*)`|"([^"]*)"', match.group(1)))


def contexts(source):
    cases = []
    for language in (1, 2, 3):
        start = source.index(f"var scriptContextV{language}TestDefs = []struct")
        block = source[start : source.index("\nfunc ", start)]
        for entry in re.split(r"\n\t\{\n", block)[1:]:
            cases.append(
                {
                    "name": field(entry, "name"),
                    "language": language,
                    "tx": field(entry, "txHex"),
                    "inputs": field(entry, "inputsHex"),
                    "outputs": field(entry, "outputsHex"),
                    "context": field(entry, "expectedCbor"),
                }
            )
    return cases


def main():
    vectors = {"data": stability(fetch(STABILITY)), "contexts": contexts(fetch(CONTEXTS))}
    assert len(vectors["data"]) == 9 and len(vectors["contexts"]) == 13
    path = pathlib.Path(__file__).with_name("vectors.json")
    path.write_text(json.dumps(vectors, indent=1) + "\n")


if __name__ == "__main__":
    main()
