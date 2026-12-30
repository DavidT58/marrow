#!/usr/bin/env python3
"""Pinned public inputs of the six Marrow network profiles.

manifest.json next to this file is the reviewed trust anchor. For each profile it pins every input
file by upstream origin (repository, commit, directory, path), byte length and SHA-256. For each
genesis file it also records the reference hash that cardano-node computes:

  byron                    Blake2b-256 of the canonical JSON rendering of the file
  shelley, alonzo, conway  Blake2b-256 of the exact file bytes

Commands (fetch, check, reference and claim use $MARROW_CACHE; fetch, reference and capture use
the network):

  fetch         download every pinned file into $MARROW_CACHE/profiles/<name>/ and verify it
  check         offline: verify the cached files, recompute the reference hashes and compare them,
                and the settings, with the manifest and with each node configuration and topology
  reference     recompute every genesis hash with the cardano-cli of the pinned cardano-node
                release of each profile (downloads the releases first)
  claim NAME    print the claim that the cached files of one profile make (input of profilecheck)
  capture NAME  download the files of one profile at its pinned commit and print the observed
                length, SHA-256 and reference hash of each

Reference capture procedure, for a new profile or a new upstream revision:

  1. In manifest.json set source.repository, source.commit (a full commit id, never a branch or a
     tag), source.directory and the path of each file that the node configuration names, and of
     the peer snapshot that the topology names (`peer_snapshot`).
  2. Run `capture NAME` and copy the printed values into the entry.
  3. Set the magic, network id, network-magic rule, forced hard forks, consensus mode and PBFT
     signature threshold from the Shelley genesis and the node configuration. Pin the node
     release, CLI and client versions.
  4. Run `fetch`, `check` and `reference`. Each genesis hash must agree three times: recomputed
     here, declared by the node configuration (when it declares one) and printed by cardano-cli.
"""
import hashlib
import json
import os
import re
import subprocess
import sys
import tarfile
import urllib.request
from fractions import Fraction
from pathlib import Path

MANIFEST = Path(__file__).resolve().parent / "manifest.json"
ERAS = ("byron", "shelley", "alonzo", "conway")
FORKS = ("shelley", "allegra", "mary", "alonzo", "babbage", "conway")


class Failure(Exception):
    """A pinned input, a reference hash or a declared setting does not match."""


def load_manifest():
    return json.loads(MANIFEST.read_bytes())


def profile(manifest, name):
    for entry in manifest["profiles"]:
        if entry["name"] == name:
            return entry
    raise Failure(f"manifest.json has no profile named {name}")


def cache_root():
    root = os.environ.get("MARROW_CACHE")
    if not root:
        raise Failure("MARROW_CACHE is not set")
    return Path(root) / "profiles"


def artifacts(entry):
    """Every pinned file of one profile."""
    yield from entry["genesis"].values()
    yield entry["config"]
    yield entry["topology"]
    for optional in ("checkpoints", "peer_snapshot"):
        if optional in entry:
            yield entry[optional]


def origin(entry, pin):
    source = entry["source"]
    repository = source["repository"].removeprefix("https://github.com/")
    return f"https://raw.githubusercontent.com/{repository}/{source['commit']}/{source['directory']}/{pin['path']}"


def pinned(path, pin):
    """Whether the file at `path` holds exactly the pinned bytes."""
    if not path.is_file() or path.stat().st_size != pin["bytes"]:
        return False
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest() == pin["sha256"]


def download(url, pin, path):
    """Fetch `url` into `path`, unless `path` already holds the pinned bytes."""
    if pinned(path, pin):
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    partial = path.with_name(path.name + ".part")
    with urllib.request.urlopen(url, timeout=120) as response, partial.open("wb") as stream:
        while chunk := response.read(1 << 20):
            stream.write(chunk)
    if not pinned(partial, pin):
        raise Failure(f"{url}: the download is not the pinned bytes")
    partial.replace(path)


def canonical_json(data):
    """The canonical JSON rendering that cardano-ledger hashes for a Byron genesis."""
    if any(escape[1] not in (b'"', b"\\") for escape in re.finditer(rb"\\(.)", data, re.S)):
        raise Failure('canonical JSON allows only the \\" and \\\\ escapes')

    def unique(pairs):
        keys = dict(pairs)
        if len(keys) != len(pairs):
            raise Failure("canonical JSON allows no duplicate key")
        return keys

    def no_fraction(text):
        raise Failure(f"canonical JSON allows no number {text}")

    value = json.loads(data, object_pairs_hook=unique, parse_float=no_fraction, parse_constant=no_fraction)

    def quote(text):
        return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'

    def render(node):
        if isinstance(node, dict):
            return "{" + ",".join(f"{quote(key)}:{render(node[key])}" for key in sorted(node)) + "}"
        if isinstance(node, list):
            return "[" + ",".join(map(render, node)) + "]"
        return quote(node) if isinstance(node, str) else json.dumps(node)

    return render(value).encode()


def reference_hash(era, data):
    if era == "byron":
        data = canonical_json(data)
    return hashlib.blake2b(data, digest_size=32).hexdigest()


def declared(config):
    """The keys that a node configuration declares: flat YAML, or the JSON envelope of 11.x."""
    if config.lstrip().startswith(b"{"):
        configuration = json.loads(config)["Configuration"]
        return {**configuration["Protocol"], **configuration["Consensus"], **configuration.get("Testing", {})}
    # The Apex files are flat YAML: identity keys are unindented `Key: value` lines.
    return dict(re.findall(r"^([A-Za-z][\w-]*):[ \t]+([^#\n]*?)[ \t]*(?:#.*)?$", config.decode(), re.M))


def claim(files, name=None):
    """The claim that a set of launch files makes. `files` maps byron, shelley, alonzo, conway and
    config to their bytes."""
    shelley = json.loads(files["shelley"])
    keys = declared(files["config"])
    forks = {era: f"Test{era.title()}HardForkAtEpoch" for era in FORKS}
    return {
        "profile": name,
        "observed": {
            "network_magic": shelley["networkMagic"],
            "network_id": shelley["networkId"],
            "requires_network_magic": {"RequiresMagic": True, "RequiresNoMagic": False}[keys["RequiresNetworkMagic"]],
            "hard_fork_epochs": {era: int(keys[key]) for era, key in forks.items() if key in keys},
            "genesis": {era: reference_hash(era, files[era]) for era in ERAS},
        },
    }


def cached_files(entry):
    """The cached launch files of a profile, after checking that they hold the pinned bytes."""
    files = {}
    for key, pin in [*entry["genesis"].items(), ("config", entry["config"])]:
        path = cache_root() / entry["name"] / pin["path"]
        if not pinned(path, pin):
            raise Failure(f"{path} is missing or changed: run bash scripts/profiles.sh fetch")
        files[key] = path.read_bytes()
    return files


def fetch(manifest):
    for entry in manifest["profiles"]:
        for pin in artifacts(entry):
            download(origin(entry, pin), pin, cache_root() / entry["name"] / pin["path"])
        print(f"fetched {entry['name']}")


def check(manifest):
    for entry in manifest["profiles"]:
        name = entry["name"]
        root = cache_root() / name
        for pin in artifacts(entry):
            if not pinned(root / pin["path"], pin):
                raise Failure(f"{root / pin['path']} is missing or changed: run bash scripts/profiles.sh fetch")
        files = cached_files(entry)
        keys = declared(files["config"])
        declared_hashes = 0
        for era, pin in entry["genesis"].items():
            title = era.title()
            if keys[f"{title}GenesisFile"] != pin["path"]:
                raise Failure(f"{name}: the configuration names another {era} genesis file")
            computed = reference_hash(era, files[era])
            if computed != pin["hash"]:
                raise Failure(f"{name}: {era} genesis hashes to {computed}, not {pin['hash']}")
            if f"{title}GenesisHash" in keys:
                declared_hashes += 1
                if keys[f"{title}GenesisHash"] != computed:
                    raise Failure(f"{name}: the configuration declares another {era} genesis hash")
        if "checkpoints" in entry:
            declared_hashes += 1
            data = (root / entry["checkpoints"]["path"]).read_bytes()
            computed = reference_hash("checkpoints", data)
            if (keys["CheckpointsFile"] != entry["checkpoints"]["path"]
                    or keys["CheckpointsFileHash"] != computed or computed != entry["checkpoints"]["hash"]):
                raise Failure(f"{name}: the configuration declares another checkpoints file")
        observed = claim(files)["observed"]
        for field in ("network_magic", "network_id", "requires_network_magic", "hard_fork_epochs"):
            if observed[field] != entry[field]:
                raise Failure(f"{name}: {field} is {observed[field]} in the files, {entry[field]} in the manifest")
        if keys.get("ConsensusMode") != entry.get("consensus_mode"):
            raise Failure(f"{name}: consensus_mode differs from the configuration")
        # cardano-node takes 0.22 without the setting.
        threshold = keys.get("PBftSignatureThreshold", "0.22")
        if Fraction(str(threshold)) != Fraction(entry["pbft_signature_threshold"]):
            raise Failure(f"{name}: the PBFT signature threshold is {threshold} in the configuration, "
                          f"{entry['pbft_signature_threshold']} in the manifest")
        topology = json.loads((root / entry["topology"]["path"]).read_bytes())
        if entry["peers"] != ("legacy-producers" if "Producers" in topology else "p2p"):
            raise Failure(f"{name}: peers differs from the topology format")
        snapshot = entry.get("peer_snapshot")
        named, pinned_path = topology.get("peerSnapshotFile"), snapshot and snapshot["path"]
        if named != pinned_path:
            raise Failure(f"{name}: the topology names peer snapshot {named}, the manifest pins {pinned_path}")
        if snapshot:
            magic = json.loads((root / pinned_path).read_bytes())["NetworkMagic"]
            if magic != entry["network_magic"]:
                raise Failure(f"{name}: the pinned peer snapshot is of network magic {magic}")
        count = sum(1 for _ in artifacts(entry))
        print(f"checked {name}: {count} files, 4 reference hashes, {declared_hashes} declared hashes agree")


def reference_cli(release):
    """The cardano-cli of one pinned cardano-node release, from its release archive."""
    pin = release["linux_x86_64"]
    archive = cache_root() / "releases" / pin["url"].rsplit("/", 1)[1]
    download(pin["url"], pin, archive)
    cli = cache_root() / "releases" / release["node"] / "cardano-cli"
    with tarfile.open(archive) as tar:
        member = next(m for m in tar if m.isfile() and m.name.removeprefix("./") == "bin/cardano-cli")
        cli.parent.mkdir(parents=True, exist_ok=True)
        cli.write_bytes(tar.extractfile(member).read())
    cli.chmod(0o755)
    version = subprocess.run([cli, "--version"], check=True, capture_output=True, text=True).stdout
    if not version.startswith(f"cardano-cli {release['cli']} "):
        raise Failure(f"{release['node']}: {version.splitlines()[0]}, not cardano-cli {release['cli']}")
    return cli


def reference(manifest):
    releases = {release["node"]: release for release in manifest["releases"]}
    tools = {}
    for entry in manifest["profiles"]:
        node = entry["reference"]["node"]
        if node not in tools:
            cli = reference_cli(releases[node])
            # `hash genesis-file` replaces `latest genesis hash`, which 10.1.1.0 still needs.
            offers = subprocess.run([cli, "hash", "--help"], capture_output=True, text=True)
            current = "genesis-file" in offers.stdout + offers.stderr
            tools[node] = cli, ["hash", "genesis-file"] if current else ["latest", "genesis", "hash"]
        cli, hash_command = tools[node]
        cached_files(entry)
        for era, pin in entry["genesis"].items():
            path = cache_root() / entry["name"] / pin["path"]
            if era == "byron":
                command = ["byron", "genesis", "print-genesis-hash", "--genesis-json", path]
            else:
                command = [*hash_command, "--genesis", path]
            printed = subprocess.run([cli, *command], check=True, capture_output=True, text=True).stdout.strip()
            if printed != pin["hash"]:
                raise Failure(f"{entry['name']}: cardano-cli prints {printed} for {era}, not {pin['hash']}")
        print(f"reference {entry['name']}: cardano-cli {releases[node]['cli']} (node {node}) prints the 4 pinned hashes")


def capture(entry):
    def observe(pin, era=None):
        with urllib.request.urlopen(origin(entry, pin), timeout=120) as response:
            data = response.read()
        seen = {"path": pin["path"], "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        if era:
            seen["hash"] = reference_hash(era, data)
        return seen

    seen = {"genesis": {era: observe(entry["genesis"][era], era) for era in ERAS}}
    for key in ("config", "topology", "checkpoints", "peer_snapshot"):
        if key in entry:
            seen[key] = observe(entry[key], key if key == "checkpoints" else None)
    return seen


def main(argv):
    command, operands = argv[0] if argv else None, argv[1:]
    if command in ("fetch", "check", "reference") and not operands:
        {"fetch": fetch, "check": check, "reference": reference}[command](load_manifest())
    elif command in ("claim", "capture") and len(operands) == 1:
        entry = profile(load_manifest(), operands[0])
        result = claim(cached_files(entry), entry["name"]) if command == "claim" else capture(entry)
        print(json.dumps(result, indent=2))
    else:
        sys.exit("usage: pins.py fetch|check|reference | claim NAME | capture NAME")


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except Failure as failure:
        sys.exit(f"error: {failure}")
