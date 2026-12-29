#!/usr/bin/env python3
"""Rebuild the Vector TPraos header vectors from a Vector node's ImmutableDB and the public
Apex-Fusion genesis files, and check them against Vector Koios. Needs network access. Run from the
repository root:

    python3 fixtures/headers/tpraos/extract.py <testnet-immutable-dir> <mainnet-immutable-dir>

The script writes a missing file and refuses a file that differs from its sources.
"""
import hashlib
import json
import sys
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
NETWORKS = {
    "testnet": {
        # Apache-2.0.
        "genesis": "https://raw.githubusercontent.com/Apex-Fusion/vector-docker/"
        "de7a1061fa7a914cd39577228327a0a81d5abd17/public-testnet/node-10.4.1/config/node/genesis/shelley/genesis.json",
        "genesis_hash": "e0cee684c016ea3bb360b48878f48c2cc5961939bca0943be9e5162b186c039c",
        "koios": "https://v2.koios.vector.testnet.apexfusion.org/api/v1",
    },
    "mainnet": {
        # Apache-2.0.
        "genesis": "https://raw.githubusercontent.com/Apex-Fusion/vector-mainnet-docker/"
        "52c68ac14efe806080c8c64134264fcd2d039adb/mainnet/node-10.5.3/config/node/genesis/shelley/genesis.json",
        "genesis_hash": "2dc036ec7f13994762414806fd83efe6e04086b8b978d0f8093cfa33e5668eea",
        # The hash before vector-mainnet-docker pull request 1 added the final newline.
        "old_genesis_hash": "6501080bf7fb440cde4ac4e35325188301c53f396b1e124a5556e9c4f333dac8",
        "koios": "https://v2.koios.vector.mainnet.apexfusion.org/api/v1",
    },
}
# The first Shelley and Alonzo blocks of both networks: (network, era, HFC era tag, slot).
VECTORS = (
    ("testnet", "shelley", 2, 43_200),
    ("mainnet", "shelley", 2, 86_412),
    ("testnet", "alonzo", 5, 302_400),
    ("mainnet", "alonzo", 5, 1_382_400),
)
CHUNK_SLOTS = 21_600


def fetch(url):
    request = urllib.request.Request(url, headers={"user-agent": "marrow-fixtures"})
    with urllib.request.urlopen(request, timeout=60) as response:
        return response.read()


def head(data, at):
    major, info = data[at] >> 5, data[at] & 31
    if info < 24:
        return major, info, at + 1
    width = 1 << (info - 24)
    return major, int.from_bytes(data[at + 1:at + 1 + width], "big"), at + 1 + width


def skip(data, at):
    major, value, at = head(data, at)
    if major in (2, 3):
        return at + value
    if major == 6:
        return skip(data, at)
    for _ in range(value if major == 4 else 2 * value if major == 5 else 0):
        at = skip(data, at)
    return at


def items(data, at, count):
    """The start offsets of `count` items from `at`."""
    starts = []
    for _ in range(count):
        starts.append(at)
        at = skip(data, at)
    return starts


def header_at(directory, tag, slot):
    """The original header bytes of the block of era `tag` at `slot`, and its body fields."""
    data = (Path(directory) / f"{slot // CHUNK_SLOTS:05}.chunk").read_bytes()
    at = 0
    while at < len(data):
        _, _, era_at = head(data, at)
        _, era, block_at = head(data, era_at)
        _, _, header_at = head(data, block_at)
        _, _, body_at = head(data, header_at)
        _, count, field_at = head(data, body_at)
        fields = items(data, field_at, count)
        if era == tag and head(data, fields[1])[1] == slot:
            return data[header_at:skip(data, header_at)], data, fields
        at = skip(data, at)
    raise SystemExit(f"no block of era tag {tag} at slot {slot} in {directory}")


def byte_string(data, at):
    _, length, start = head(data, at)
    return data[start:start + length]


def store(path, content):
    if not path.exists():
        path.write_bytes(content)
    elif path.read_bytes() != content:
        raise SystemExit(f"{path.name} differs from its sources")


def check(name, what, expected, found):
    if expected != found:
        raise SystemExit(f"{name}: {what} is {found!r}, expected {expected!r}")


def overlay_index(slot, first_slot, decentralisation, spacing, keys):
    """The reference's classifyOverlaySlot for d = 1: every slot is an overlay slot."""
    check("genesis", "decentralisationParam", 1, decentralisation)
    position = slot - first_slot
    if position % spacing:
        raise SystemExit(f"slot {slot} is not an active overlay slot")
    return position // spacing % keys


def main():
    if len(sys.argv) != 3:
        raise SystemExit("usage: extract.py <testnet-immutable-dir> <mainnet-immutable-dir>")
    directories = {"testnet": sys.argv[1], "mainnet": sys.argv[2]}
    genesis = {}
    for network, source in NETWORKS.items():
        raw = fetch(source["genesis"])
        check(network, "genesis hash", source["genesis_hash"], hashlib.blake2b(raw, digest_size=32).hexdigest())
        if "old_genesis_hash" in source:
            old = raw.removesuffix(b"\n")
            check(network, "old genesis hash", source["old_genesis_hash"], hashlib.blake2b(old, digest_size=32).hexdigest())
        store(HERE / f"vector-{network}-shelley-genesis.json", raw)
        genesis[network] = json.loads(raw)

    for network, era, tag, slot in VECTORS:
        name = f"vector-{network}-{era}-{slot}"
        parameters = genesis[network]
        koios = NETWORKS[network]["koios"]
        header, data, fields = header_at(directories[network], tag, slot)
        block = json.loads(fetch(f"{koios}/blocks?abs_slot=eq.{slot}"))[0]
        check(name, "block hash", block["hash"], hashlib.blake2b(header, digest_size=32).hexdigest())
        nonce = json.loads(fetch(f"{koios}/epoch_params?_epoch_no={block['epoch_no']}"))[0]["nonce"]
        if era == "shelley":
            check(name, "first epoch nonce", NETWORKS[network]["genesis_hash"], nonce)

        delegates = parameters["genDelegs"]
        keys = sorted(delegates)
        spacing = int(1 / parameters["activeSlotsCoeff"])
        first_slot = slot - block["epoch_slot"]
        index = overlay_index(slot, first_slot, parameters["protocolParams"]["decentralisationParam"], spacing, len(keys))
        delegate = delegates[keys[index]]
        # fields[3] is the issuer key and fields[4] the VRF key.
        issuer = hashlib.blake2b(byte_string(data, fields[3]), digest_size=28).hexdigest()
        vrf = hashlib.blake2b(byte_string(data, fields[4]), digest_size=32).hexdigest()
        check(name, "issuer", delegate["delegate"], issuer)
        check(name, "VRF key", delegate["vrf"], vrf)

        context = {
            "network": f"vector-{network}",
            "era": era,
            "block_number": block["block_height"],
            "slot": slot,
            "epoch": block["epoch_no"],
            "epoch_first_slot": first_slot,
            "header_hash": block["hash"],
            "epoch_nonce": nonce,
            "slots_per_kes_period": parameters["slotsPerKESPeriod"],
            "max_kes_evolutions": parameters["maxKESEvolutions"],
            "pool_id": delegate["delegate"],
            "vrf_key_hash": delegate["vrf"],
            "source": {
                "header": f"ImmutableDB chunk {slot // CHUNK_SLOTS:05} of a Vector {network} node",
                "epoch_nonce_and_block": koios,
                "issuer": f"genesis delegate {index} by genesis key hash order (overlay slot, d = 1)",
                "genesis": NETWORKS[network]["genesis"],
            },
        }
        store(HERE / f"{name}.cbor", header)
        store(HERE / f"{name}.json", (json.dumps(context, indent=2) + "\n").encode())
        print(f"{name}: {len(header)} header bytes match Koios and genesis delegate {index}")


if __name__ == "__main__":
    main()
