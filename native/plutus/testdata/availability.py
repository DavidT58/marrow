#!/usr/bin/env python3
"""Regenerate availability.json: the first protocol version at which the reference
ledger admits each FLAT builtin tag in PlutusV1, V2 and V3.

usage: availability.py SOURCE_DIR > availability.json
SOURCE_DIR holds these files of github.com/IntersectMBO/plutus at commit
261766ad1d582bce8c86bad1af7a3b0e5355b21c (Apache-2.0):
  plutus-ledger-api/src/PlutusLedgerApi/Common/Versions.hs
  plutus-ledger-api/src/PlutusLedgerApi/Common/ProtocolVersions.hs
  plutus-core/plutus-core/src/PlutusCore/Default/Builtins.hs
"""

import hashlib
import json
import re
import sys
from pathlib import Path

COMMIT = "261766ad1d582bce8c86bad1af7a3b0e5355b21c"
SHA256 = {
    "Versions.hs": "36a8c4665bc78de33eb8853af6da8031f34e31e9c2a4baa7e6b9c70ec4f0b59b",
    "ProtocolVersions.hs": "b8969765d7f4b4c1cf970ea80d411a53c305b65e5b478e66c3b04638b11d0552",
    "Builtins.hs": "d5cbc975e3442b496dce65a024ec28b90678787791dc274349d60e995ecdf422",
}
LANGUAGES = ("PlutusV1", "PlutusV2", "PlutusV3")


def load(root, name):
    data = (root / name).read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA256[name]:
        raise SystemExit(f"{name}: sha256 does not match the pin")
    return data.decode()


def block(text, start, end):
    begin = text.index(start)
    return text[begin:text.index(end, begin)]


def main():
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    root = Path(sys.argv[1])
    versions = load(root, "Versions.hs")
    protocols = load(root, "ProtocolVersions.hs")
    builtins = load(root, "Builtins.hs")

    pv = {name: int(number) for name, number in
          re.findall(r"^(\w+PV) = MajorProtocolVersion (\d+)$", protocols, re.M)}
    encode = block(builtins, "encodeBuiltin . \\case", "decode = go")
    names = {int(tag): name for name, tag in re.findall(r"^ +(\w+) -> (\d+)$", encode, re.M)}
    if sorted(names) != list(range(len(names))):
        raise SystemExit("builtin tags are not contiguous")

    batches = {name: re.findall(r"\w+", body) for name, body in
               re.findall(r"^(batch\w+) =\n +\[(.*?)\]", versions, re.M | re.S)}
    batches["batch4"] = batches["batch4a"] + batches["batch4b"]
    introduced = dict(re.findall(
        r"(PlutusV\d) -> (\w+PV)", block(versions, "ledgerLanguageIntroducedIn = \\case", "\n\n")))
    table = block(versions, "builtinsIntroducedIn =\n", "builtinsAvailableIn ::")
    first = {}
    for language, section in zip(*[iter(re.split(r"^ +(PlutusV\d) ->\n", table, flags=re.M)[1:])] * 2):
        # futurePV marks builtins that no protocol version has released.
        entries = [(pv[when], union) for when, union in
                   re.findall(r"\(\s*(\w+PV)\s*,\s*Set\.fromList\s*\(?\s*([^()]*?)\s*\)?\s*\)", section)
                   if when != "futurePV"]
        since = {}
        for when, union in sorted(entries):
            for batch in re.findall(r"batch\w+", union):
                for name in batches[batch]:
                    since.setdefault(name, max(when, pv[introduced[language]]))
        first[language] = [since.get(names[tag], 0) for tag in range(len(names))]

    json.dump({
        "source": {"commit": COMMIT, "license": "Apache-2.0", "files_sha256": SHA256},
        "languages": {str(i + 1): first[language] for i, language in enumerate(LANGUAGES)},
    }, sys.stdout, separators=(",", ":"))
    print()


if __name__ == "__main__":
    main()
