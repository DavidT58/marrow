#!/usr/bin/env python3
"""A private devnet in which epochs start past their randomness window, and the answers of the
stock nodes to DebugNewEpochState while the pulser of such a block runs.

    python3 fixtures/epochpulse/capture.py OUT [--keep DIR]

No real chain has such an epoch: a producer forges only within 3k/f slots of its tip, and the
window is 4k/f. So the devnet is forged with k = 10 and answered with k = 3: the answering nodes
load the forger's ImmutableDB, which checks no header proof, and their ledger has the reward window
of k = 3, 12 slots. The forger sleeps (SIGSTOP) outside the slots of WINDOWS. Epochs 5 and 6 then
start at slot 13 to 14 (within twice the window: the pulser of that block reads the epoch before)
and past slot 24 (past twice the window: the update is complete at once). The other epochs start
before the window. Epoch 3 votes protocol 9, so epoch 4 is Conway. The reward parameters of epoch 5
still have protocol 8, except under node 10.1.4, whose consensus ticks the Babbage parameters into
Conway. The update of epoch 5's first block pays the fee of the vote a second time: the fee pot and
the fee snapshot are below zero in epochs 6 and 7, the reward update of epoch 7 takes that into its
pot, and epoch 8 has paid it back.

Everything runs with a loopback interface only, with disposable keys that `cardano-cli conway
genesis create-testnet-data` makes. OUT gets the genesis, configuration and topology files of the
forger, chain.blocks (the blocks of the chain up to the last point), points.json, and for each
release RELEASE/manifest.json (the profile pulse-devnet under its node rules) and
RELEASE/POINT.cbor, its answer for the point as the node sends it.
"""

import argparse
import hashlib
import importlib.util
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "tools/reference"))
sys.path.insert(0, str(REPO / "tools/state"))
import n2c  # noqa: E402
import reference  # noqa: E402  the pinned node releases and profile files


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    loaded = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(loaded)
    return loaded


# The ImmutableDB that ends inside a chunk.
prefix = module("classicepoch_capture", REPO / "fixtures/classicepoch/capture.py").prefix

NET_MARK = "MARROW_PULSE_NETNS"
MAGIC = 42
FORGER = "10.5.3"
# The highest node-to-client version of each release that answers.
RELEASES = {"10.1.4": 18, "10.4.1": 20, "10.5.3": 20, "11.2.4": 23}
FORGE_K, QUERY_K = 10, 3
EPOCH = 100
SLOT = 0.4  # seconds
# The slots of each epoch in which the forger runs. No gap reaches its horizon of 30 slots.
SPARSE = [(1, 4), (20, 21), (40, 41), (60, 61), (80, 81), (98, 99)]
WINDOWS = {0: SPARSE, 1: SPARSE, 2: SPARSE, 3: [(1, 8), *SPARSE[1:]], 4: SPARSE,
           5: [(14, 23), *SPARSE[2:]], 6: [(26, 45), *SPARSE[3:]], 7: SPARSE, 8: [(1, 20)]}
VOTE_EPOCH = 3
# The points of the answers at the first block of epoch 5 and after it, by their count of blocks.
AGES = {"stale-0": 0, "stale-3": 3, "stale-done": 8}


def blake2b(data):
    return hashlib.blake2b(data, digest_size=32).hexdigest()


class Tools:
    def __init__(self, root, manifest, version):
        self.release = next(r for r in manifest["releases"] if r["node"] == version)
        pin = self.release["linux_x86_64"]
        folder = reference.unpacked(root, f"cardano-node-{version}", pin["url"], pin["sha256"],
                                    ["./bin/cardano-node", "./bin/cardano-cli"])
        self.node, self.cli_bin = folder / "cardano-node", folder / "cardano-cli"

    def cli(self, *argv):
        result = subprocess.run([self.cli_bin, *map(str, argv)], capture_output=True, text=True,
                                timeout=120)
        if result.returncode:
            raise SystemExit(f"cardano-cli {' '.join(map(str, argv[:4]))}: {result.stderr[:3000]}")
        return result.stdout.strip()


def start_node(tools, run, config, topology, port, *extra):
    log = open(run / "node.log", "ab")
    argv = [tools.node, "run", "--config", config, "--topology", topology, "--database-path", run / "db",
            "--socket-path", run / "node.socket", "--host-addr", "127.0.0.1", "--port", str(port), *extra]
    return subprocess.Popen(argv, stdout=log, stderr=log, cwd=run)


def stop_node(node):
    node.send_signal(signal.SIGCONT)
    node.send_signal(signal.SIGINT)
    try:
        node.wait(timeout=60)
    except subprocess.TimeoutExpired:
        node.kill()
        node.wait()


def wait_socket(node, run):
    for _ in range(240):
        if node.poll() is not None:
            raise SystemExit("the node stopped:\n" + (run / "node.log").read_text()[-4000:])
        if (run / "node.socket").exists():
            return
        time.sleep(0.25)
    raise SystemExit("the node opened no socket")


def genesis(tools, root, manifest, work, start):
    """The genesis files of the devnet for k = FORGE_K, in `work`, and the key folder."""
    keys = work / "testnet"
    stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(start))
    tools.cli("conway", "genesis", "create-testnet-data", "--genesis-keys", 1, "--pools", 2,
              "--transient-stake-delegators", 6, "--utxo-keys", 1, "--testnet-magic", MAGIC,
              "--total-supply", 45_000_000_000_000_000, "--delegated-supply", 20_000_000_000_000_000,
              "--start-time", stamp, "--out-dir", keys)
    vector = next(p for p in manifest["profiles"] if p["name"] == "vector-testnet")
    preprod = next(p for p in manifest["profiles"] if p["name"] == "cardano-preprod")
    pinned = dict(reference.profile_files(root, vector))
    apex = json.loads(pinned[vector["genesis"]["shelley"]["path"]].read_bytes())["protocolParams"]
    shelley = json.loads((keys / "shelley-genesis.json").read_bytes())
    shelley.update(securityParam=FORGE_K, activeSlotsCoeff=1.0, epochLength=EPOCH, slotLength=SLOT,
                   systemStart=stamp, updateQuorum=1)
    shelley["protocolParams"] = {**apex, "protocolVersion": {"major": 8, "minor": 0}}
    # A margin and a cost, so that the operators get rewards.
    for pool in shelley["staking"]["pools"].values():
        pool.update(margin=0.05, cost=1000)
    byron = json.loads((keys / "byron-genesis.json").read_bytes())
    byron["protocolConsts"]["k"] = FORGE_K
    byron["startTime"] = start
    contents = {
        "byron": json.dumps(byron).encode(),
        "shelley": (json.dumps(shelley, indent=1) + "\n").encode(),
        "alonzo": pinned[vector["genesis"]["alonzo"]["path"]].read_bytes(),
        # Preprod's Conway genesis is in the form that every release here reads.
        "conway": dict(reference.profile_files(root, preprod))[preprod["genesis"]["conway"]["path"]].read_bytes(),
    }
    return keys, contents


def configuration(tools, folder, contents, envelope=False):
    """config.json and the genesis files `contents` in `folder`; the hashes of the files."""
    hashes = {}
    for era, content in contents.items():
        path = folder / f"{era}-genesis.json"
        path.write_bytes(content)
        # A Byron genesis is hashed in its canonical form; the others as their bytes stand.
        hashes[era] = tools.cli("byron", "genesis", "print-genesis-hash", "--genesis-json", path) \
            if era == "byron" else blake2b(content)
    files = {}
    for era in ("Byron", "Shelley", "Alonzo", "Conway"):
        files[f"{era}GenesisFile"] = f"{era.lower()}-genesis.json"
        files[f"{era}GenesisHash"] = hashes[era.lower()]
    forks = {f"Test{era}HardForkAtEpoch": 0 for era in ("Shelley", "Allegra", "Mary", "Alonzo", "Babbage")}
    tracing = {"": {"backends": ["Stdout HumanFormatUncoloured"], "severity": "Notice"}}
    if envelope:  # node 11 reads this form; the flat one would need a Dijkstra genesis.
        config = {"Version": 2, "MinNodeVersion": "11.2.0", "Configuration": {
            "Consensus": {"ConsensusMode": "PraosMode"}, "HermodTracing": reference.LAB_TRACING,
            "Protocol": {**files, "RequiresNetworkMagic": "RequiresMagic"}, "Testing": forks}}
    else:
        config = {"Protocol": "Cardano", "RequiresNetworkMagic": "RequiresMagic",
                  "LastKnownBlockVersion-Major": 3, "LastKnownBlockVersion-Minor": 0,
                  "LastKnownBlockVersion-Alt": 0, "ConsensusMode": "PraosMode", "EnableP2P": True,
                  "PeerSharing": False, "TurnOnLogging": True, "TurnOnLogMetrics": False,
                  "UseTraceDispatcher": True, "TraceOptions": tracing, **files, **forks}
    (folder / "config.json").write_text(json.dumps(config, indent=1) + "\n")
    (folder / "topology.json").write_text(json.dumps(reference.EMPTY_TOPOLOGY, indent=1) + "\n")
    return hashes


def vote(tools, keys, work, contents):
    """A signed transaction that votes protocol 9 in epoch VOTE_EPOCH."""
    proposal = work / "update.proposal"
    tools.cli("compatible", "babbage", "governance", "action", "create-protocol-parameters-update",
              "--epoch", VOTE_EPOCH, "--genesis-verification-key-file",
              keys / "genesis-keys/genesis1/key.vkey", "--protocol-major-version", 9,
              "--protocol-minor-version", 0, "--out-file", proposal)
    utxo = keys / "utxo-keys/utxo1"
    net = ["--testnet-magic", MAGIC]
    txin = tools.cli("latest", "genesis", "initial-txin", *net, "--verification-key-file", utxo / "utxo.vkey")
    address = tools.cli("latest", "genesis", "initial-addr", *net, "--verification-key-file", utxo / "utxo.vkey")
    raw = json.loads(tools.cli("latest", "address", "info", "--address", address))["base16"]
    funds = json.loads(contents["shelley"])["initialFunds"][raw]
    fee = 300_000
    tx = work / "vote.signed"
    tools.cli("compatible", "babbage", "transaction", "signed-transaction", "--tx-in", txin,
              "--tx-out", f"{address}+{funds - fee}", "--fee", fee, "--update-proposal-file", proposal,
              "--signing-key-file", utxo / "utxo.skey", "--signing-key-file",
              keys / "delegate-keys/delegate1/key.skey", *net, "--out-file", tx)
    return tx


def forge(tools, keys, config, run, start, tx):
    """The forger's chain: run it in the slots of WINDOWS, and leave its ImmutableDB in run/db."""
    bulk = []
    for pool in ("pool1", "pool2"):
        folder = keys / "pools-keys" / pool
        bulk.append([json.loads((folder / name).read_bytes()) for name in ("opcert.cert", "vrf.skey", "kes.skey")])
    (run / "bulk.json").write_text(json.dumps(bulk))
    os.chmod(run / "bulk.json", 0o600)
    node = start_node(tools, run, config / "config.json", config / "topology.json", 3001,
                      "--bulk-credentials-file", run / "bulk.json")

    def until(slot):
        time.sleep(max(0.0, start + slot * SLOT - time.time()))

    try:
        wait_socket(node, run)
        for epoch, windows in sorted(WINDOWS.items()):
            for first, last in windows:
                until(epoch * EPOCH + first - 0.25)
                node.send_signal(signal.SIGCONT)
                if epoch == VOTE_EPOCH and first == 1:
                    tools.cli("latest", "transaction", "submit", "--tx-file", tx, "--testnet-magic", MAGIC,
                              "--socket-path", run / "node.socket")
                until(epoch * EPOCH + last + 0.5)
                node.send_signal(signal.SIGSTOP)
                if node.poll() is not None:
                    raise SystemExit("the forger stopped:\n" + (run / "node.log").read_text()[-4000:])
    finally:
        stop_node(node)


def chain(immutable):
    """(chunk, index in chunk, slot, header hash, block) of the ImmutableDB."""
    out = []
    for path in sorted(immutable.glob("*.secondary")):
        number = int(path.stem)
        secondary = path.read_bytes()
        data = (immutable / f"{number:05}.chunk").read_bytes()
        entries = [secondary[i:i + 56] for i in range(0, len(secondary), 56)]
        offsets = [int.from_bytes(entry[:8], "big") for entry in entries] + [len(data)]
        for index, entry in enumerate(entries):
            out.append((number, index, int.from_bytes(entry[48:56], "big"), entry[16:48],
                        data[offsets[index]:offsets[index + 1]]))
    return out


def chosen(blocks):
    """The points: name to the number of blocks of the chain up to the point."""
    first = {}
    for at, (_, _, slot, _, _) in enumerate(blocks):
        first.setdefault(slot // EPOCH, at)
    window = 4 * QUERY_K
    slots = [blocks[first[epoch]][2] % EPOCH for epoch in range(9)]
    early = [slot for epoch, slot in enumerate(slots) if epoch not in (5, 6)]
    if any(slot > window for slot in early) or not window < slots[5] <= 2 * window or slots[6] <= 2 * window:
        raise SystemExit(f"the epochs start at the slots {slots} and the chain is not usable")

    def past(epoch, start):
        """The number of blocks up to the first block of `epoch` past slot `start` of it."""
        return next(at for at in range(first[epoch], len(blocks)) if blocks[at][2] % EPOCH > start) + 1

    stale = {name: first[5] + age + 1 for name, age in AGES.items()}
    last = blocks[stale["stale-done"] - 1]
    if last[2] // EPOCH != 5 or last[2] % EPOCH > 2 * window:
        raise SystemExit(f"the pulser of epoch 5 has not {max(AGES.values())} blocks within twice the window")
    # The pulser of epoch 4 starts in its own epoch; that of epoch 7 too, with the pot below zero.
    return {"normal-0": past(4, window), **stale, "late-0": first[6] + 1, "overdrawn-0": past(7, window),
            "overdrawn-done": past(7, 2 * window), "repaid-0": first[8] + 1}


def answer(tools, release, query, source, at, blocks, work):
    """The result of DebugNewEpochState of `release` after the first `at` blocks, and the era."""
    chunk, index, slot, header_hash, _ = blocks[at - 1]
    run = work / "answer"
    shutil.rmtree(run, ignore_errors=True)
    (run / "db").mkdir(parents=True)
    (run / "db/protocolMagicId").write_text(str(MAGIC))
    total = sum(1 for block in blocks if block[0] == chunk)
    if index + 1 < total:
        prefix(source, chunk + 1, index + 1, run / "db/immutable")
    else:
        reference.copy_chunks(source, run / "db/immutable", chunk + 1)
    node = start_node(tools, run, query / "config.json", query / "topology.json", 3002)
    try:
        wait_socket(node, run)
        deadline = time.monotonic() + 120
        while True:
            try:
                with n2c.Client(run / "node.socket", MAGIC, version=RELEASES[release]) as client:
                    point = n2c.decode(client.query([3]))
                    if point and point[0] == slot and point[1] == header_hash:
                        era = n2c.ERAS[n2c.decode(client.query([0, [2, [1]]]))]
                        return client.query([0, [0, [n2c.ERAS.index(era), n2c.NEW_EPOCH_STATE]]]), era
                    if time.monotonic() > deadline:
                        raise SystemExit(f"node {release} has the tip {point}, not slot {slot}")
            except OSError:
                if time.monotonic() > deadline:
                    raise
            time.sleep(0.5)
    finally:
        stop_node(node)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("out", type=Path)
    parser.add_argument("--keep", type=Path, help="keep the work folder here")
    args = parser.parse_args()
    root = Path(os.environ.get("MARROW_CACHE") or Path.home() / ".cache/marrow/m0")
    manifest = json.loads(reference.MANIFEST.read_bytes())
    tools = {version: Tools(root, manifest, version) for version in RELEASES}
    # Every pinned file is here now: the chain runs with a loopback interface only.
    vector = next(p for p in manifest["profiles"] if p["name"] == "vector-testnet")
    preprod = next(p for p in manifest["profiles"] if p["name"] == "cardano-preprod")
    reference.profile_files(root, vector)
    reference.profile_files(root, preprod)
    if not os.environ.get(NET_MARK):
        os.environ[NET_MARK] = "1"
        script = 'ip link set lo up && exec "$0" "$@"'
        os.execvp("unshare", ["unshare", "--user", "--map-root-user", "--net", "--", "sh", "-c", script,
                              sys.executable, *sys.argv])
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    work = Path(args.keep or tempfile.mkdtemp(prefix="pulse.")).resolve()
    work.mkdir(parents=True, exist_ok=True)

    forger = tools[FORGER]
    start = int(time.time()) + 10
    keys, contents = genesis(forger, root, manifest, work, start)
    hashes = configuration(forger, out, contents)
    query = work / "query"
    query.mkdir()
    shelley = json.loads(contents["shelley"])
    shelley["securityParam"] = QUERY_K
    queried = {**contents, "shelley": (json.dumps(shelley, indent=1) + "\n").encode()}
    configuration(forger, query, queried)
    envelope = work / "envelope"
    envelope.mkdir()
    configuration(forger, envelope, queried, envelope=True)

    run = work / "forge"
    run.mkdir()
    forge(forger, keys, out, run, start, vote(forger, keys, work, contents))
    source = run / "db/immutable"
    blocks = chain(source)
    points = chosen(blocks)

    for release, version in RELEASES.items():
        (out / release).mkdir(exist_ok=True)
        for name, at in points.items():
            result, era = answer(tools[release], release, envelope if release.startswith("11.") else query,
                                 source, at, blocks, work)
            (out / release / f"{name}.cbor").write_bytes(result)
            print(f"{release} {name}: {at} blocks, slot {blocks[at - 1][2]}, {era}, {len(result)} bytes",
                  flush=True)

    last = max(points.values())
    (out / "chain.blocks").write_bytes(b"".join(block[4] for block in blocks[:last]))
    record = {"randomness_window": 4 * QUERY_K, "epoch_slots": EPOCH,
              "points": [{"name": name, "blocks": at, "slot": blocks[at - 1][2]}
                         for name, at in sorted(points.items(), key=lambda item: item[1])]}
    (out / "points.json").write_text(json.dumps(record, indent=1) + "\n")

    def pinned(name, digest=None):
        data = (out / name).read_bytes()
        entry = {"path": name, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        return entry if digest is None else {**entry, "hash": digest}

    for release in RELEASES:
        profile = {"name": "pulse-devnet", "network_magic": MAGIC, "network_id": "Testnet",
                   "requires_network_magic": True,
                   "hard_fork_epochs": {era: 0 for era in ("shelley", "allegra", "mary", "alonzo", "babbage")},
                   "consensus_mode": "PraosMode", "pbft_signature_threshold": "0.22", "peers": "p2p",
                   "reference": {"node": release, "clients": []},
                   "source": {"repository": "https://example.invalid/marrow-pulse-devnet", "commit": "0" * 40,
                              "directory": "generated", "license": "Apache-2.0"},
                   "genesis": {era: pinned(f"{era}-genesis.json", hashes[era]) for era in contents},
                   "config": pinned("config.json"), "topology": pinned("topology.json")}
        (out / release / "manifest.json").write_text(json.dumps(
            {"schema": "marrow-profiles/1", "releases": [tools[release].release], "profiles": [profile]},
            indent=1) + "\n")
    if not args.keep:
        shutil.rmtree(work)


if __name__ == "__main__":
    main()
