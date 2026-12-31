#!/usr/bin/env python3
"""Regenerate availability.json: the first protocol version at which each plutus release of a
pinned node admits each FLAT builtin tag in PlutusV1, V2 and V3, 0 for never.

usage: availability.py SOURCE_DIR > availability.json
SOURCE_DIR holds the unpacked plutus-core and plutus-ledger-api source packages of the three
releases from https://chap.intersectmbo.org/package/ (Apache-2.0).
"""

import hashlib
import json
import re
import sys
from pathlib import Path

# Node release, plutus release and the SHA-256 of the files read.
RELEASES = {
    "136": ("1.36.0.0", {
        "Versions.hs": "1ceb378c87d558bfb22a5c37326682ba33567ac5be3736fa25fe4359211a48bc",
        "ProtocolVersions.hs": "a946f847ad19e7e4555942a1eea8c3eccfcf57b0604431459581e41e7b020b7c",
        "Builtins.hs": "14ef776f10e6befcc0966a3686f155fae05488c93c5e9987f67bc1e0756953bf",
    }),
    "145": ("1.45.0.0", {
        "Versions.hs": "91565c974574dc147a2482a04c16ca1f9f6d3727329654a178fbfff5326f8c88",
        "ProtocolVersions.hs": "892d3f06c20a2aafaef97a2563fe85656f7250685f32842bc130c042a559cc05",
        "Builtins.hs": "51dc39edf8a780cb0494cd3f5e2557a779c3068f87af0f1ced1c64aafff103c9",
    }),
    "171": ("1.71.0.0", {
        "Versions.hs": "36a8c4665bc78de33eb8853af6da8031f34e31e9c2a4baa7e6b9c70ec4f0b59b",
        "ProtocolVersions.hs": "b8969765d7f4b4c1cf970ea80d411a53c305b65e5b478e66c3b04638b11d0552",
        "Builtins.hs": "d5cbc975e3442b496dce65a024ec28b90678787791dc274349d60e995ecdf422",
    }),
}
PATHS = {
    "Versions.hs": "plutus-ledger-api-{}/src/PlutusLedgerApi/Common/Versions.hs",
    "ProtocolVersions.hs": "plutus-ledger-api-{}/src/PlutusLedgerApi/Common/ProtocolVersions.hs",
    "Builtins.hs": "plutus-core-{}/plutus-core/src/PlutusCore/Default/Builtins.hs",
}
LANGUAGES = ("PlutusV1", "PlutusV2", "PlutusV3")


def load(root, version, pins, name):
    data = (root / PATHS[name].format(version)).read_bytes()
    if hashlib.sha256(data).hexdigest() != pins[name]:
        raise SystemExit(f"{version} {name}: sha256 does not match the pin")
    return data.decode()


def block(text, start, end):
    begin = text.index(start)
    return text[begin:text.index(end, begin)]


def entries_of(text):
    return [(when, union) for when, union in re.findall(
        r"\(\s*(\w+PV)\s*,\s*Set\.fromList\s*\(?\s*([^()]*?)\s*\)?\s*\)", text)]


def since_of_release(versions, pv, language_pv):
    """{language: {builtin name: first protocol}} of one release's builtinsIntroducedIn."""
    since = {language: {} for language in LANGUAGES}
    if "builtinsIntroducedIn =\n  \\case" in versions:  # 1.71: a table per language
        batches = {name: re.findall(r"\w+", body) for name, body in
                   re.findall(r"^(batch\w+) =\n +\[(.*?)\]", versions, re.M | re.S)}
        batches["batch4"] = batches["batch4a"] + batches["batch4b"]
        table = block(versions, "builtinsIntroducedIn =\n", "builtinsAvailableIn ::")
        for language, section in zip(*[iter(re.split(r"^ +(PlutusV\d) ->\n", table, flags=re.M)[1:])] * 2):
            if language not in since:
                continue
            for when, union in entries_of(section):
                if when == "futurePV":  # a builtin that no protocol version has released
                    continue
                for batch in re.findall(r"batch\w+", union):
                    for name in batches[batch]:
                        first = max(pv[when], language_pv[language])
                        since[language][name] = min(since[language].get(name, first), first)
        return since
    # 1.36 and 1.45: one map from (language, protocol) to builtins; a language has the builtins
    # of every earlier language from the protocol of their entry.
    table = block(versions, "builtinsIntroducedIn = Map.fromList [", "\n  ]")
    for introduced, when, body in re.findall(
            r"\(\((PlutusV\d), (\w+PV)\), Set\.fromList \[(.*?)\]\)", table, re.S):
        if when == "futurePV":
            continue
        for language in LANGUAGES:
            if language < introduced:
                continue
            for name in re.findall(r"\b[A-Z]\w+", body):
                first = max(pv[when], language_pv[language])
                since[language][name] = min(since[language].get(name, first), first)
    return since


def main():
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    root = Path(sys.argv[1])
    releases = {}
    for key, (version, pins) in RELEASES.items():
        versions = load(root, version, pins, "Versions.hs")
        protocols = load(root, version, pins, "ProtocolVersions.hs")
        builtins = load(root, version, pins, "Builtins.hs")
        pv = {name: int(number) for name, number in
              re.findall(r"^(\w+PV) = MajorProtocolVersion (\d+)$", protocols, re.M)}
        names = {int(tag): name for tag, name in
                 re.findall(r"^ +(?:where )?go (\d+) *= pure (\w+)$", builtins, re.M)}
        if sorted(names) != list(range(len(names))):
            raise SystemExit(f"{version}: builtin tags are not contiguous")
        introduced = dict(re.findall(
            r"(PlutusV\d) -> (\w+PV)", block(versions, "ledgerLanguageIntroducedIn = \\case", "\n\n")))
        language_pv = {language: pv[introduced[language]] for language in LANGUAGES}
        since = since_of_release(versions, pv, language_pv)
        releases[key] = {str(i + 1): [since[language].get(names[tag], 0) for tag in range(len(names))]
                         for i, language in enumerate(LANGUAGES)}
    json.dump({"source": {"license": "Apache-2.0",
                          "releases": {key: {"plutus": version, "files_sha256": pins}
                                       for key, (version, pins) in RELEASES.items()}},
               "releases": releases}, sys.stdout, separators=(",", ":"))
    print()


if __name__ == "__main__":
    main()
