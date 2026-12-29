#!/usr/bin/env python3
"""Offline acceptance of the six network profiles with the built proof executable.

From the repository root, after `bash scripts/profiles.sh fetch`:

    blood --frozen build profiles.main -o OUT
    python3 tests/profiles.py OUT

The harness checks the cached public inputs (fixtures/profiles/pins.py), then asks the executable
about claims made from their real bytes. It alters those bytes for each refused case. It needs
$MARROW_CACHE and no network.
"""
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "fixtures" / "profiles"))
import pins  # noqa: E402

# The files that each profile is swapped with. The four profiles that share magic 764824073 are
# paired with each other.
PARTNERS = {
    "vector-testnet": "vector-mainnet",
    "vector-mainnet": "vector-testnet",
    "prime-mainnet": "cardano-mainnet",
    "cardano-mainnet": "prime-mainnet",
    "prime-testnet": "cardano-preprod",
    "cardano-preprod": "prime-testnet",
}


def newline_changed(data):
    """The same text with the final newline removed, or added when there is none."""
    return data[:-1] if data.endswith(b"\n") else data + b"\n"


def magic_changed(shelley):
    changed, count = re.subn(rb'("networkMagic"\s*:\s*)(\d+)', lambda m: m[1] + b"%d" % (int(m[2]) + 1), shelley)
    assert count == 1, "shelley genesis without exactly one networkMagic"
    return changed


def override_changed(config):
    """Drop one forced hard fork, or force one where there is none."""
    if config.lstrip().startswith(b"{"):
        document = json.loads(config)
        document["Configuration"]["Protocol"]["TestShelleyHardForkAtEpoch"] = 0
        return json.dumps(document).encode()
    dropped, count = re.subn(rb"(?m)^TestBabbageHardForkAtEpoch:.*\n", b"", config)
    return dropped if count else config + b"\nTestShelleyHardForkAtEpoch: 0\n"


def cases(manifest):
    """(label, claim, expected output line) for every accepted and refused case."""
    files = {entry["name"]: pins.cached_files(entry) for entry in manifest["profiles"]}
    magic = {entry["name"]: entry["network_magic"] for entry in manifest["profiles"]}
    assert sorted(files) == sorted(PARTNERS), "the manifest does not hold the six profiles"
    for name, own in files.items():
        other = PARTNERS[name]
        mismatch = f"refuse mismatch profile={name} field="
        yield "named", pins.claim(own, name), f"accept {name}"
        yield "files only", pins.claim(own), f"accept {name}"

        # Exact bytes fix the Shelley hash, and with it the chain (the Vector newline repair).
        newline = {**own, "shelley": newline_changed(own["shelley"])}
        yield "newline, named", pins.claim(newline, name), mismatch + "shelley"
        yield "newline, files only", pins.claim(newline), "refuse no-match"
        crlf = {**own, "shelley": own["shelley"].replace(b"\n", b"\r\n")}
        yield "CRLF line ends", pins.claim(crlf, name), mismatch + "shelley"
        # The Byron hash covers canonical JSON, so the reference node accepts this change.
        yield "newline in byron", pins.claim({**own, "byron": newline_changed(own["byron"])}, name), f"accept {name}"

        yield f"files of {other}", pins.claim(files[other], name), f"refuse wrong-profile claimed={name} actual={other}"
        mixed = {**own, "shelley": files[other]["shelley"]}
        field = "network_magic" if magic[name] != magic[other] else "shelley"
        yield f"shelley genesis of {other}", pins.claim(mixed, name), mismatch + field
        yield f"shelley genesis of {other}, files only", pins.claim(mixed), "refuse no-match"

        yield "network magic", pins.claim({**own, "shelley": magic_changed(own["shelley"])}, name), \
            mismatch + "network_magic"
        yield "forced hard forks", pins.claim({**own, "config": override_changed(own["config"])}, name), \
            mismatch + "hard_fork_epochs"
    yield "unknown name", pins.claim(files["cardano-preprod"], "preview"), "refuse unknown-profile preview"


def invalid_manifests(manifest):
    """(label, manifest, text the refusal must contain)."""
    shared = json.loads(json.dumps(manifest))
    first, second = shared["profiles"][0], shared["profiles"][1]
    for era in pins.ERAS:
        second["genesis"][era]["hash"] = first["genesis"][era]["hash"]
    yield "two profiles with one identity", shared, "SharedIdentity"
    misspelled = json.loads(json.dumps(manifest))
    misspelled["profiles"][0]["network_magik"] = 1
    yield "unknown manifest key", misspelled, "network_magik"


def main(argv):
    if len(argv) != 1:
        sys.exit("usage: tests/profiles.py PATH_TO_PROFILES_PROOF")
    binary = str(Path(argv[0]).resolve())
    manifest = pins.load_manifest()
    pins.check(manifest)

    failures, accepted, refused = [], 0, 0
    with tempfile.TemporaryDirectory() as directory:
        claim_path = Path(directory) / "claim.json"
        manifest_path = Path(directory) / "manifest.json"

        def run(manifest_file, claim):
            claim_path.write_text(json.dumps(claim))
            return subprocess.run([binary, manifest_file, claim_path], capture_output=True, text=True, timeout=30)

        for label, claim, expected in cases(manifest):
            result = run(pins.MANIFEST, claim)
            status = 0 if expected.startswith("accept ") else 1
            if result.stdout != expected + "\n" or result.returncode != status:
                failures.append(f"{claim['profile']} {label}: want {expected!r}, got {result.stdout!r} "
                                f"status {result.returncode} {result.stderr!r}")
            elif status:
                refused += 1
            else:
                accepted += 1

        claim = pins.claim(pins.cached_files(manifest["profiles"][0]), "vector-testnet")
        for label, changed, text in invalid_manifests(manifest):
            manifest_path.write_text(json.dumps(changed))
            result = run(manifest_path, claim)
            if result.returncode != 2 or result.stdout or text not in result.stderr:
                failures.append(f"{label}: status {result.returncode} {result.stdout!r} {result.stderr!r}")
            else:
                refused += 1

    for failure in failures:
        print(f"FAIL {failure}", file=sys.stderr)
    if failures:
        sys.exit(1)
    print(f"profiles: {accepted} accepted and {refused} refused cases passed")


if __name__ == "__main__":
    main(sys.argv[1:])
