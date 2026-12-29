#!/usr/bin/env python3
"""Offline acceptance of the six network profiles with the built proof executable.

From the repository root, after `bash scripts/profiles.sh fetch`:

    blood --frozen build profilecheck.main -o OUT
    python3 tests/profiles.py OUT

The harness checks the cached public inputs (fixtures/profiles/pins.py), then asks the executable
about claims made from their real bytes. It alters those bytes for each refused case, and it
checks that `pins.py check` refuses damaged copies of the inputs. It needs $MARROW_CACHE and no
network.
"""
import contextlib
import io
import json
import os
import re
import shutil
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
        document["Configuration"].setdefault("Testing", {})["TestShelleyHardForkAtEpoch"] = 0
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
    short = json.loads(json.dumps(manifest))
    pins.profile(short, "cardano-preprod")["peer_snapshot"]["sha256"] = "00"
    yield "malformed peer snapshot digest", short, "Digest"


def damaged_inputs(manifest):
    """(label, manifest, damage to a copy of the cache, text `pins.py check` must refuse with)."""
    snapshot = Path("cardano-mainnet") / pins.profile(manifest, "cardano-mainnet")["peer_snapshot"]["path"]
    other = Path("cardano-preprod") / pins.profile(manifest, "cardano-preprod")["peer_snapshot"]["path"]

    def change_a_byte(root):
        data = (root / snapshot).read_bytes()
        (root / snapshot).write_bytes(data.replace(b"1", b"2", 1))

    yield "changed peer snapshot", manifest, change_a_byte, "peer-snapshot.json is missing or changed"
    swapped = json.loads(json.dumps(manifest))
    pins.profile(swapped, "cardano-mainnet")["peer_snapshot"] = pins.profile(swapped, "cardano-preprod")["peer_snapshot"]
    yield ("peer snapshot of another network", swapped, lambda root: shutil.copy(root / other, root / snapshot),
           "peer snapshot is of network magic 1")
    unpinned = json.loads(json.dumps(manifest))
    del pins.profile(unpinned, "cardano-mainnet")["peer_snapshot"]
    yield "unpinned peer snapshot", unpinned, lambda root: None, "the manifest pins None"


def check_refusal(manifest, damage):
    """What `pins.py check` says about a damaged copy of the cached inputs; `.None` if it passes."""
    cache = os.environ["MARROW_CACHE"]
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory) / "profiles"
        # Only the profile folders: the cache can also hold large release archives.
        for entry in manifest["profiles"]:
            shutil.copytree(pins.cache_root() / entry["name"], root / entry["name"])
        damage(root)
        os.environ["MARROW_CACHE"] = directory
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                pins.check(manifest)
        except pins.Failure as failure:
            return str(failure)
        finally:
            os.environ["MARROW_CACHE"] = cache
    return None


def main(argv):
    if len(argv) != 1:
        sys.exit("usage: tests/profiles.py PATH_TO_PROFILECHECK")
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

    for label, changed, damage, text in damaged_inputs(manifest):
        refusal = check_refusal(changed, damage)
        if refusal is None or text not in refusal:
            failures.append(f"{label}: want a refusal with {text!r}, got {refusal!r}")
        else:
            refused += 1

    for failure in failures:
        print(f"FAIL {failure}", file=sys.stderr)
    if failures:
        sys.exit(1)
    print(f"profiles: {accepted} accepted and {refused} refused cases passed")


if __name__ == "__main__":
    main(sys.argv[1:])
