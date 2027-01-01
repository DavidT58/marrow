#!/usr/bin/env python3
"""A private stock network for the relay (M4) and mempool (M5) checks.

    cluster.py [--relay stock|marrow] [--marrow PATH] [--producers N] [--scenario NAME]
               [--seconds S] [--k K] [--f F] [--epoch SLOTS] [--conway-epoch N] [--magic M]
               [--delay S] [--depth D] [--no-tx] [--keep DIR]

Each run makes a new synthetic chain with the stock cardano-cli (`conway genesis
create-testnet-data`) inside private user, network, mount and pid namespaces. Only the
loopback exists there. All keys, databases and logs are on a tmpfs that goes away with the
run: no key outlives it, and nothing reaches a public network. The stock node and CLI are
the pinned 10.5.3 release of tools/reference. The chain starts in Babbage and Conway begins
at epoch 1 (--conway-epoch 0: from genesis).

Topology: stock block producers <-> relay <-> reader (a stock node with the relay as its
only peer). Each producer link passes a delay proxy of peers.py, which can also cut, hold or
change it. A reference node (stock, initiator only) follows all producers directly and
serves no peer, so the relay stays the only path between producers (except in rollback and
outage). Observers follow each node and record its chain.

--relay marrow puts `marrow run` in the relay position. --marrow PATH (a binary or a
release prefix with bin/marrow) also runs `marrow check-config` on the generated files,
`marrow follow` from the relay and `marrow replay` of the reader's blocks. The generated
manifest is at PREFIX/share/marrow/manifest.json next to a copy of the binary.

Scenarios: baseline; slow-bodies (BlockFetch on the links of producer 1 takes 1.5 s each
way); silent (from 20 s to 40 s producer 1 announces its blocks and never delivers them to
the relay); rollback (the relay and producers 2 and 3 do not hear of each other's new
blocks until the relay's branch has D blocks, D = k by default; then producer 1 stops and
the partition heals: up to k the relay must switch, beyond k it must not).

These scenarios have two producers and no transaction. They start once the relay follows
both producers, run step by step with a limit on each step, and end with the check that the
relay serves its whole chain byte for byte as the producers forged it.

outage: every producer link goes down at once for 20 s, then returns. The producers stay
connected to each other and go on. The relay and the reader must catch up.
slow-reader: two downstreams with a tiny receive window ask the relay for its chain about
4 MB over, 100 ranges in flight at most; one reads 512 B/s, the other half a mux segment
and nothing more. The relay's send buffers are capped (in the private network only), so its
writes to them block. Over 120 s it must keep following the producers and serving the reader.
The reader that continues at 512 B/s must get all requested ranges when it drains.
bad-body: the relay hears of no new block until the producers' chains fork at its tip. It
asks for the longer branch, hears of the shorter one, and gets the first block of the longer
branch with a synthetic transaction in its body: the header is authentic and no longer
commits to the body. The relay must not adopt it, and must take the shorter branch without
any other block. Then the shorter producer stops and the longer branch is served unchanged,
on the same connections for 20 s and, if the relay does not take it there, on new ones (the
stock relay stops fetching from a peer after such a body and keeps the connection).

stdout: one JSON report. Exit status: 0 all checks pass, 1 a check fails, 125 the harness
fails.
"""

import argparse
import ctypes
import fcntl
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "reference"))
import peers  # noqa: E402
import reference  # noqa: E402  the pinned stock releases

NODE_RELEASE = "10.5.3"
MOUNT_MARK = "MARROW_CLUSTER_RUN"  # inside the namespaces: the folder for the run's tmpfs
UNSHARE = ["unshare", "--user", "--map-current-user", "--keep-caps", "--net", "--mount",
           "--pid", "--fork", "--kill-child", "--mount-proc", "--"]
PUBLIC_MAGICS = {1, 2, 4, 141, 3311, 764824073}
RELAY_PORT, READER_PORT, REFERENCE_PORT = 3000, 3010, 3020
PROFILE = "private-cluster"
APEX_PROFILE = "vector-testnet"  # its public protocol parameters and cost models
ERAS = ("Shelley", "Allegra", "Mary", "Alonzo", "Babbage", "Conway")
TOTAL_SUPPLY, DELEGATED_SUPPLY = 30_000_000_000_000, 20_000_000_000_000
TX_AFTER = 65  # seconds: a node asks a new peer for transactions only after about 60 s
SILENT = (20, 40)
CUT_AT = 15
STEPPED = ("outage", "slow-reader", "bad-body")  # drive() runs these step by step
OUTAGE = 20  # seconds without any producer
SLOW_WINDOW = 120  # cross several stall deadlines and the first window update
ALONE = 20  # seconds for the relay to take the genuine branch over the faulted connections
RECOVERY = 90  # seconds after their reset
SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)


class Failure(Exception):
    pass


class NodeExit(Failure):
    def __init__(self, name, status):
        super().__init__(f"{name} stopped with status {status}")
        self.name = name


class Stop(BaseException):
    def __init__(self, signum):
        self.signum = signum


def interrupt(signum, _frame):
    raise Stop(signum)


def log(message):
    try:
        print(f"cluster: {message}", file=sys.stderr, flush=True)
    except OSError:
        pass


def pinned_inputs():
    """(folder of the pinned cardano-node and cardano-cli, manifest release entry, genesis
    files of the APEX_PROFILE profile by era)."""
    root = Path(os.environ.get("MARROW_CACHE") or Path.home() / ".cache/marrow/m0").resolve()
    manifest = json.loads(reference.MANIFEST.read_bytes())
    entry = next(r for r in manifest["releases"] if r["node"] == NODE_RELEASE)
    pin = entry["linux_x86_64"]
    (root / "reference").mkdir(parents=True, exist_ok=True)
    with open(root / "reference/lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        folder = reference.unpacked(root, f"cardano-node-{NODE_RELEASE}", pin["url"],
                                    pin["sha256"], ["./bin/cardano-node", "./bin/cardano-cli"])
        profile = next(p for p in manifest["profiles"] if p["name"] == APEX_PROFILE)
        files = dict(reference.profile_files(root, profile))
    genesis = {era: files[profile["genesis"][era]["path"]]
               for era in ("shelley", "alonzo", "conway")}
    return folder, entry, genesis


def common_prefix(left, right):
    n = 0
    while n < min(len(left), len(right)) and left[n]["hash"] == right[n]["hash"]:
        n += 1
    return n


def relation(chain, base):
    """How far `chain` is behind `base` and how many of its blocks `base` does not have."""
    n = common_prefix(chain, base)
    return {"height": len(chain), "behind": len(base) - n, "forked": len(chain) - n}


def follows(relation_):
    """In step up to the block that may still be on its way."""
    return relation_["behind"] <= 1 and relation_["forked"] <= 1


def spread(samples):
    """Percentiles of (milliseconds, slot) samples, and the slot of the slowest one."""
    if not samples:
        return None
    ordered = sorted(samples)

    def at(q):
        return ordered[min(len(ordered) - 1, int(q * len(ordered)))][0]

    return {"count": len(ordered), "p50": round(at(0.5)), "p95": round(at(0.95)),
            "max": round(ordered[-1][0]), "max_slot": ordered[-1][1]}


def rss_mb(pid):
    status = Path(f"/proc/{pid}/status").read_text()
    return int(status.split("VmRSS:")[1].split()[0]) // 1024


def chain_point(block):
    return block["slot"], bytes.fromhex(block["hash"])


class Node:
    def __init__(self, name, folder, argv, env):
        self.name, self.folder, self.argv, self.env = name, folder, argv, env
        self.log = folder / "node.log"
        self.process = None

    def start(self):
        with open(self.log, "wb") as out:
            self.process = subprocess.Popen(self.argv, cwd=self.folder, env=self.env,
                                            stdin=subprocess.DEVNULL, stdout=out,
                                            stderr=subprocess.STDOUT)

    def stop(self):
        if self.process is None or self.process.poll() is not None:
            return
        self.process.send_signal(signal.SIGINT)  # cardano-node closes its database cleanly
        try:
            self.process.wait(timeout=20)
        except subprocess.TimeoutExpired:
            log(f"{self.name} did not stop within 20 s: kill it")
            self.process.kill()
            self.process.wait()


class Cluster:
    def __init__(self, args, run, stock, release, apex):
        self.args, self.run, self.release, self.apex = args, run, release, apex
        self.node_bin, self.cli_bin = stock / "cardano-node", stock / "cardano-cli"
        self.config = run / "config"
        self.producers = [f"producer{i}" for i in range(1, args.producers + 1)]
        self.nodes, self.observers, self.links = {}, {}, {}
        self.tx, self.fork = None, None
        self.marrow_bin = None
        self.marrow_manifest = run / "marrow/share/marrow/manifest.json"
        self.gates = {}  # bad-body: what each producer's links let through
        self.extra, self.verdicts = {}, {}  # the report and checks of a STEPPED scenario

    def cli(self, *argv):
        result = subprocess.run([self.cli_bin, *map(str, argv)], capture_output=True, text=True,
                                timeout=60)
        if result.returncode:
            raise Failure(f"cardano-cli {' '.join(map(str, argv[:3]))}: "
                          f"{result.stderr.strip()[-2000:]}")
        return result.stdout

    def socket(self, name):
        return self.run / name / "node.socket"

    def make_genesis(self):
        args, out = self.args, self.run / "testnet"
        self.start = int(time.time()) + 10
        start = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.start))
        self.cli("conway", "genesis", "create-testnet-data", "--pools", args.producers,
                 "--transient-stake-delegators", 2 * args.producers, "--utxo-keys", 1,
                 "--testnet-magic", args.magic, "--total-supply", TOTAL_SUPPLY,
                 "--delegated-supply", DELEGATED_SUPPLY, "--start-time", start, "--out-dir", out)
        shelley = json.loads((out / "shelley-genesis.json").read_bytes())
        shelley.update(securityParam=args.k, activeSlotsCoeff=args.f, epochLength=args.epoch,
                       slotLength=1, systemStart=start)
        # The Apex protocol parameters, with Babbage's protocol version, or Conway's when
        # the chain starts there.
        apex = json.loads(self.apex["shelley"].read_bytes())["protocolParams"]
        shelley["protocolParams"] = {**apex, "protocolVersion": {
            "major": 8 if args.conway_epoch else 10, "minor": 0}}
        byron = json.loads((out / "byron-genesis.json").read_bytes())
        byron["protocolConsts"]["k"] = args.k
        byron["startTime"] = self.start
        files = {"byron": json.dumps(byron).encode(), "shelley": json.dumps(shelley).encode(),
                 # Cost models and governance settings: the pinned Apex files, byte for byte.
                 "alonzo": self.apex["alonzo"].read_bytes(),
                 "conway": self.apex["conway"].read_bytes()}
        self.config.mkdir()
        self.genesis = {}
        for era, content in files.items():
            path = self.config / f"{era}-genesis.json"
            path.write_bytes(content)
            digest = (self.cli("byron", "genesis", "print-genesis-hash", "--genesis-json", path)
                      if era == "byron" else
                      self.cli("hash", "genesis-file", "--genesis", path)).strip()
            self.genesis[era] = (path, digest)
        self.pools = {}
        for i, name in enumerate(self.producers, 1):
            keys = out / f"pools-keys/pool{i}"
            pool = self.cli("conway", "stake-pool", "id", "--cold-verification-key-file",
                            keys / "cold.vkey", "--output-hex").strip()
            self.pools[pool] = name

    def hard_forks(self):
        """The first epoch of each era that the configuration forces."""
        forks = {era: 0 for era in ERAS[:-1]}
        forks[ERAS[-1]] = self.args.conway_epoch
        return forks

    def node_config(self, initiator_only):
        config = {"Protocol": "Cardano", "RequiresNetworkMagic": "RequiresMagic",
                  "LastKnownBlockVersion-Major": 3, "LastKnownBlockVersion-Minor": 0,
                  "LastKnownBlockVersion-Alt": 0}
        for era, (path, digest) in self.genesis.items():
            config[f"{era.title()}GenesisFile"] = path.name
            config[f"{era.title()}GenesisHash"] = digest
        config.update({f"Test{era}HardForkAtEpoch": epoch
                       for era, epoch in self.hard_forks().items()})
        config.update({
            "ConsensusMode": "PraosMode", "EnableP2P": True, "PeerSharing": False,
            "TargetNumberOfRootPeers": 8, "TargetNumberOfKnownPeers": 8,
            "TargetNumberOfEstablishedPeers": 8, "TargetNumberOfActivePeers": 8,
            # As the Apex configurations: a second peer is asked while a first one stalls.
            "MaxConcurrencyBulkSync": 1, "MaxConcurrencyDeadline": 2,
            "TurnOnLogging": True, "TurnOnLogMetrics": False, "UseTraceDispatcher": True,
            "TraceOptions": {"": {"backends": ["Stdout HumanFormatUncoloured"],
                                  "severity": "Info"}}})
        if initiator_only:
            config["DiffusionMode"] = "InitiatorOnly"
        return config

    def write_node(self, name, ports, initiator_only=False):
        """The configuration and topology of a node whose only roots are `ports`."""
        config = self.config / f"{name}.json"
        config.write_text(json.dumps(self.node_config(initiator_only), indent=1) + "\n")
        points = [{"address": "127.0.0.1", "port": port} for port in ports]
        roots = [{"accessPoints": points, "advertise": False, "trustable": True,
                  "hotValency": len(points), "warmValency": len(points)}] if points else []
        topology = self.config / f"{name}-topology.json"
        topology.write_text(json.dumps({"localRoots": roots, "publicRoots": [],
                                        "bootstrapPeers": None, "useLedgerAfterSlot": -1},
                                       indent=1) + "\n")
        (self.run / name).mkdir()
        return config, topology

    def run_argv(self, binary, name, port, config, topology):
        return [binary, "run", "--config", config, "--topology", topology,
                "--database-path", self.run / name / "db", "--socket-path", self.socket(name),
                "--host-addr", "127.0.0.1", "--port", str(port)]

    def stock_node(self, name, port, ports, keys=(), initiator_only=False):
        config, topology = self.write_node(name, ports, initiator_only)
        argv = self.run_argv(self.node_bin, name, port, config, topology) + list(keys)
        env = {"PATH": os.defpath, "HOME": str(self.run / name)}
        self.nodes[name] = Node(name, self.run / name, argv, env)

    def plan(self):
        """Nodes, their topologies and the delay proxies between producers and the relay."""
        args = self.args
        majority = {"rollback": self.producers[1:], "outage": self.producers}.get(args.scenario, [])
        for i, name in enumerate(self.producers, 1):
            to_producer, to_relay = 4000 + i, 4100 + i
            if args.scenario == "bad-body":
                gate = self.gates[name] = peers.Gate()
                self.links[name] = [
                    peers.MessageLink(to_producer, RELAY_PORT + i, args.delay, gate, True),
                    peers.MessageLink(to_relay, RELAY_PORT, args.delay, gate, False)]
            else:
                self.links[name] = [peers.Link(to_producer, RELAY_PORT + i, args.delay),
                                    peers.Link(to_relay, RELAY_PORT, args.delay)]
            keys = self.run / f"testnet/pools-keys/pool{i}"
            direct = [RELAY_PORT + j for j, other in enumerate(self.producers, 1)
                      if name in majority and other in majority and other != name]
            self.stock_node(name, RELAY_PORT + i, [to_relay, *direct],
                            ["--shelley-kes-key", keys / "kes.skey",
                             "--shelley-vrf-key", keys / "vrf.skey",
                             "--shelley-operational-certificate", keys / "opcert.cert"])
        relay_roots = [4000 + i for i in range(1, args.producers + 1)]
        if args.relay == "stock":
            self.stock_node("relay", RELAY_PORT, relay_roots)
        else:
            config, topology = self.write_node("relay", relay_roots)
            argv = self.run_argv(self.marrow_bin, "relay", RELAY_PORT, config, topology)
            self.nodes["relay"] = Node("relay", self.run / "relay", argv, self.marrow_env)
        self.stock_node("reader", READER_PORT, [RELAY_PORT])
        self.stock_node("reference", REFERENCE_PORT,
                        [RELAY_PORT + i for i in range(1, args.producers + 1)],
                        initiator_only=True)
        if args.scenario == "slow-bodies":
            for link in self.links[self.producers[0]]:
                link.delays[3] = 1.5  # BlockFetch

    def manifest(self):
        """A profile manifest of the generated chain, for Marrow."""
        def pin(path, digest=None):
            data = path.read_bytes()
            out = {"path": path.name, "bytes": len(data), "sha256": reference.sha256(path)}
            return out if digest is None else {**out, "hash": digest}

        config, topology = self.config / "relay.json", self.config / "relay-topology.json"
        profile = {
            "name": PROFILE, "network_magic": self.args.magic, "network_id": "Testnet",
            "requires_network_magic": True,
            "hard_fork_epochs": {era.lower(): at for era, at in self.hard_forks().items()},
            "consensus_mode": "PraosMode", "pbft_signature_threshold": "0.22", "peers": "p2p",
            "reference": {"node": NODE_RELEASE, "clients": []},
            "source": {"repository": "https://example.invalid/marrow-private-cluster",
                       "commit": "0" * 40, "directory": "generated", "license": "Apache-2.0"},
            "genesis": {era: pin(path, digest) for era, (path, digest) in self.genesis.items()},
            "config": pin(config), "topology": pin(topology),
        }
        return {"schema": "marrow-profiles/1", "releases": [self.release], "profiles": [profile]}

    def prepare_marrow(self):
        """A release prefix in the run folder: bin/marrow, lib/ if the source has one, and
        share/marrow/manifest.json (written once the node files exist)."""
        source = self.args.marrow.resolve()
        binary = source / "bin/marrow" if source.is_dir() else source
        if not os.access(binary, os.X_OK):
            raise Failure(f"no marrow executable at {binary}")
        prefix = self.run / "marrow"
        (prefix / "bin").mkdir(parents=True)
        self.marrow_bin = prefix / "bin/marrow"
        shutil.copy2(binary, self.marrow_bin)
        # Taking a bundle's bin/marrow out of its directory also moves the origin
        # of its relative library paths. Treat it like the bundle, even via a symlink.
        root = binary.parent.parent
        bundled = source.is_dir() or (binary.parent.name == "bin" and (root / "SHA256SUMS").is_file()
                                      and (root / "lib/libmarrow_plutus.so").is_file())
        libraries = [os.environ.get("LD_LIBRARY_PATH", "")]
        if bundled and (root / "lib").is_dir():
            shutil.copytree(root / "lib", prefix / "lib")
            libraries.insert(0, str(prefix / "lib"))
        elif (workspace_plutus := root.parent / "pkg/plutus/lib").is_dir():
            libraries.insert(0, str(workspace_plutus))
        self.marrow_env = {"PATH": os.defpath, "HOME": str(self.run),
                           "LD_LIBRARY_PATH": ":".join(filter(None, libraries))}

    def marrow(self, *argv, config="relay"):
        argv = [self.marrow_bin, *argv, "--config", self.config / f"{config}.json",
                "--manifest", self.marrow_manifest]
        result = subprocess.run(argv, capture_output=True, text=True, timeout=120,
                                env=self.marrow_env, cwd=self.run)
        if result.returncode:
            return {"status": result.returncode, "error": result.stderr.strip()[-2000:]}
        return {"status": 0, "output": json.loads(result.stdout)}

    def write_manifest(self):
        self.marrow_manifest.parent.mkdir(parents=True)
        self.marrow_manifest.write_text(json.dumps(self.manifest(), indent=1) + "\n")

    def check_config(self):
        result = self.marrow("check-config", "--topology", self.config / "relay-topology.json")
        seen = result.get("output", {})
        result["pass"] = (seen.get("profile") == PROFILE and seen.get("magic") == self.args.magic
                          and seen.get("byron_epoch_slots") == 10 * self.args.k
                          and seen.get("shelley_epoch_slots") == self.args.epoch
                          and seen.get("origin_pools") == self.args.producers)
        return result

    def observe(self):
        for name in self.nodes:
            port = self.nodes[name].argv[self.nodes[name].argv.index("--port") + 1]
            address = self.socket(name) if name == "reference" else ("127.0.0.1", int(port))
            self.observers[name] = peers.Observer(
                name, str(address) if name == "reference" else address, self.args.magic)
            self.observers[name].start()

    def check_alive(self):
        for node in self.nodes.values():
            status = node.process.poll()
            if status is not None:
                raise NodeExit(node.name, status)

    def submit(self, now):
        """A small payment from the genesis funds, submitted to the relay socket only."""
        keys, out = self.run / "testnet/utxo-keys/utxo1", self.run / "tx"
        out.mkdir()
        net = ["--testnet-magic", self.args.magic]
        query = ["--socket-path", self.socket("reference"), *net]
        sender = self.cli("conway", "address", "build", "--payment-verification-key-file",
                          keys / "utxo.vkey", *net).strip()
        funds = json.loads(self.cli("conway", "query", "utxo", "--address", sender,
                                    "--output-json", *query))
        if not funds:
            raise Failure("the genesis key has no funds")
        source = max(funds, key=lambda point: funds[point]["value"]["lovelace"])
        self.cli("conway", "address", "key-gen", "--verification-key-file", out / "pay.vkey",
                 "--signing-key-file", out / "pay.skey")
        receiver = self.cli("conway", "address", "build", "--payment-verification-key-file",
                            out / "pay.vkey", *net).strip()
        self.cli("conway", "transaction", "build", *query, "--tx-in", source,
                 "--tx-out", f"{receiver}+5000000", "--change-address", sender,
                 "--out-file", out / "tx.body")
        self.cli("conway", "transaction", "sign", "--tx-body-file", out / "tx.body",
                 "--signing-key-file", keys / "utxo.skey", *net, "--out-file", out / "tx.signed")
        txid = self.cli("conway", "transaction", "txid", "--output-text", "--tx-file",
                        out / "tx.signed").strip()
        if txid.startswith("{"):
            txid = json.loads(txid)["txhash"]
        self.tx = {"id": txid, "submitted_at_s": round(now, 1)}
        result = subprocess.run(
            [self.cli_bin, "conway", "transaction", "submit", "--tx-file", out / "tx.signed",
             "--socket-path", self.socket("relay"), "--testnet-magic", str(self.args.magic)],
            capture_output=True, text=True, timeout=60)
        if result.returncode:
            self.tx["refused_by_relay"] = result.stderr.strip()[-2000:]
        log(f"submitted {txid} to the relay at {now:.1f} s: status {result.returncode}")

    def conway(self):
        """Whether the chain has a Conway block: before the first one, a node refuses the payment."""
        chain = self.observers["reference"].snapshot()
        return bool(chain) and reference.ERA_NAMES.get(chain[-1]["era"]) == "Conway"

    def find_tx(self, now):
        for block in reversed(self.observers["reference"].snapshot()):
            if self.tx["id"] in block["txs"]:
                self.tx["included"] = {
                    "slot": block["slot"], "block": block["block"], "hash": block["hash"],
                    "producer": self.pools.get(block["issuer"], block["issuer"]),
                    "after_s": round(now - self.tx["submitted_at_s"], 1)}
                return

    def cut(self):
        for name in self.producers[1:]:
            for link in self.links[name]:
                link.mute()
        self.fork = {"cut_at_s": CUT_AT, "target_depth": self.args.depth}
        log(f"cut {', '.join(self.producers[1:])} off the relay")

    def heal_when_forked(self, now):
        """Heal once the relay's own branch has `depth` blocks and the other is longer.
        Producer 1 stops first: the relay's branch stops growing, so the limit of k blocks
        decides alone."""
        if self.fork is None or "healed_at_s" in self.fork:
            return
        mine = self.observers["relay"].snapshot()
        other = self.observers[self.producers[1]].snapshot()
        if len(mine) - common_prefix(mine, other) < self.args.depth or len(other) <= len(mine):
            return
        self.nodes.pop(self.producers[0]).stop()
        time.sleep(0.3)  # its last block reaches the relay
        mine = self.observers["relay"].snapshot()
        other = self.observers[self.producers[1]].snapshot()
        n = common_prefix(mine, other)
        for name in self.producers[1:]:
            for link in self.links[name]:
                link.deliver()
        self.fork.update(healed_at_s=round(now, 1), depth=len(mine) - n,
                         majority_depth=len(other) - n, majority=[b["hash"] for b in other[n:]],
                         held_announcements=sum(link.held for name in self.producers[1:]
                                                for link in self.links[name]))
        log(f"healed: the relay branch has {len(mine) - n} blocks, the other {len(other) - n}")

    def events(self):
        if self.args.scenario == "silent":
            quiet = self.links[self.producers[0]][0]  # relay to producer 1
            return [(SILENT[0], quiet.withhold_blocks), (SILENT[1], quiet.deliver)]
        if self.args.scenario == "rollback":
            return [(CUT_AT, self.cut)]
        return []

    def drive(self):
        """Run the scenario: until --seconds after the system start, or step by step."""
        if self.args.scenario in STEPPED:
            getattr(self, self.args.scenario.replace("-", "_"))()
            return
        begin = time.monotonic() + (self.start - time.time())
        events = self.events()
        while True:
            now = time.monotonic() - begin
            self.check_alive()
            while events and events[0][0] <= now:
                events.pop(0)[1]()
            self.heal_when_forked(now)
            if self.args.tx and self.tx is None and now >= self.args.tx_after and self.conway():
                self.submit(now)
            if self.tx and "included" not in self.tx:
                self.find_tx(now)
            done = not self.tx or "included" in self.tx or now >= self.args.seconds + 30
            if now >= self.args.seconds and done:
                return
            time.sleep(0.1)

    def wait(self, ready, limit):
        """Poll `ready` while the nodes run, for at most `limit` seconds; its last result."""
        deadline = time.monotonic() + limit
        while True:
            self.check_alive()
            if (result := ready()) or time.monotonic() >= deadline:
                return result
            time.sleep(0.05)

    def pause(self, seconds):
        self.wait(lambda: False, seconds)

    def hashes(self, name):
        return [b["hash"] for b in self.observers[name].snapshot()]

    def warm_up(self):
        """Wait until the relay is in step with both producers and has some immutable blocks."""
        def ready():
            relay = self.observers["relay"].snapshot()
            return (time.time() >= self.start + 20 and len(relay) >= self.args.k + 3
                    and all(follows(relation(relay, self.observers[p].snapshot()))
                            for p in self.producers))
        check = "the relay followed both producers before the fault"
        self.verdicts[check] = bool(self.wait(ready, 90))
        return self.verdicts[check]

    def outage(self):
        """Every producer link goes down at once for OUTAGE seconds; then the peers return."""
        cut, back, reader_back = names = (
            "every producer link was cut and the chain went on without the relay",
            "the relay caught up when the peers returned", "the reader caught up with the relay")
        self.verdicts.update(dict.fromkeys(names, False))
        if not self.warm_up():
            return
        links = [link for name in self.producers for link in self.links[name]]
        height = len(self.hashes("reference"))
        down = time.monotonic()
        for link in links:
            link.down()
        self.step(f"every producer link is down, {height} blocks on the reference")
        self.pause(1)  # what was on its way arrives
        quiet_from = time.monotonic()
        self.pause(OUTAGE - 1)
        heard = [h for h, times in list(self.observers["relay"].adopted.items())
                 if times[-1] > quiet_from]
        missed = self.hashes("reference")[height:]
        self.verdicts[cut] = all(link.cut for link in links) and not heard and len(missed) >= 3
        target = self.hashes("reference")[-2]  # not the tip, which may still lose a battle
        up = time.monotonic()
        for link in links:
            link.up()
        self.step(f"the peers return, {len(missed)} blocks on")
        self.verdicts[back] = bool(self.wait(lambda: target in self.hashes("relay"), 90))
        relay_s = time.monotonic() - up
        self.verdicts[reader_back] = bool(self.wait(lambda: target in self.hashes("reader"), 30))
        reader_s = time.monotonic() - up
        self.step(f"the relay has the chain {relay_s:.1f} s after the return, the reader "
                  f"{reader_s:.1f} s")
        self.pause(10)
        self.extra = {"down_at_s": round(down - self.clock_zero(), 1), "outage_s": OUTAGE,
                      "blocks_missed": len(missed),
                      "connections_cut": sum(link.cut for link in links),
                      "connections_refused": sum(link.refused for link in links),
                      "relay_caught_up_s": round(relay_s, 2),
                      "reader_caught_up_s": round(reader_s, 2)}

    def clock_zero(self):
        """The monotonic time of slot 0."""
        return time.monotonic() - (time.time() - self.start)

    def step(self, message):
        log(f"{self.args.scenario} at slot {time.time() - self.start:.1f}: {message}")

    def slow_reader(self):
        """Two downstreams that hardly read ask the relay for its chain many times over; it
        must keep following the producers and serving the reader."""
        held, kept, intact = names = (
            "the relay held unsent data for each slow downstream",
            "the relay followed the producers and served the reader meanwhile",
            "the slow downstreams got the blocks that they asked for")
        self.verdicts.update(dict.fromkeys(names, False))
        if not self.warm_up():
            return
        chain = self.observers["relay"].snapshot()
        points = [list(chain_point(chain[0])), list(chain_point(chain[-1]))]
        with reference.Client(RELAY_PORT, self.args.magic) as client:
            blocks = list(client.fetch(*points))
        copies = 4_000_000 // sum(map(len, blocks)) + 1
        # In this private network only: the relay's send buffers for new connections stay
        # small, so 100 ranges in flight block its writes to a slow downstream.
        Path("/proc/sys/net/ipv4/tcp_wmem").write_text("4096 16384 65536")
        readers = [peers.SlowReader(RELAY_PORT, self.args.magic, points, blocks, copies, rate)
                   for rate in (512, 0)]
        for reader in readers:
            reader.start()
        pid = self.nodes["relay"].process.pid
        queues, closed = [[] for _ in readers], [None] * len(readers)
        memory = [rss_mb(pid)]
        begin = time.monotonic()
        while time.monotonic() < begin + SLOW_WINDOW:
            self.check_alive()
            for i, reader in enumerate(readers):
                if reader.local_port:
                    state = peers.send_queue(RELAY_PORT, reader.local_port)
                    if state and state[0]:
                        queues[i].append(state[1])
                    elif closed[i] is None:
                        closed[i] = round(time.monotonic() - begin, 1)
            memory.append(rss_mb(pid))
            time.sleep(0.25)
        end = time.monotonic()
        in_window = [(reader.received, reader.batches) for reader in readers]
        for reader in readers:
            reader.drain.set()
        self.wait(lambda: all(r.batches + r.refused >= r.copies or not r.is_alive()
                              for r in readers), 20)
        for reader in readers:
            reader.stopping.set()
            reader.join(5)
        relayed, served, missing = self.delays_of(begin, end - 5)
        self.verdicts[kept] = (len(relayed) >= 3 and not missing
                               and max(ms for ms, _ in relayed + served) < 5000)
        downstreams = []
        for reader, queue, after, (read, answered) in zip(readers, queues, closed, in_window):
            downstreams.append({**reader.report(), "read_bytes_in_window": read,
                                "answered_in_window": answered, "relay_closed_after_s": after,
                                "stuck_s": round(0.25 * sum(q > 0 for q in queue), 1),
                                "send_queue_max": max(queue, default=0)})
        self.verdicts[held] = all(
            d["stuck_s"] >= (0.25 if d["closed_by_relay"] else 10)
            and d["answered_in_window"] < copies for d in downstreams)
        self.verdicts[intact] = all(
            not d["mismatched"] and not d["error"]
            and (d["answered_ranges"] == copies or (not reader.rate and d["closed_by_relay"]))
            for reader, d in zip(readers, downstreams))
        self.extra = {"window_s": SLOW_WINDOW, "range_blocks": len(blocks), "ranges": copies,
                      "range_bytes": sum(map(len, blocks)), "downstreams": downstreams,
                      "blocks_in_window": len(relayed), "missed_in_window": missing,
                      "forged_to_relay_in_window_ms": spread(relayed),
                      "relay_to_reader_in_window_ms": spread(served),
                      "relay_rss_mb": {"start": memory[0], "peak": max(memory),
                                       "end": memory[-1]}}

    def delays_of(self, begin, end):
        """(forged to relay, relay to reader, blocks missing) of the reference chain's blocks
        forged from `begin` to `end`, delays as (milliseconds, slot) samples."""
        adopted = {name: observer.adopted for name, observer in self.observers.items()}
        relayed, served, missing = [], [], 0
        for facts in self.observers["reference"].snapshot():
            h, forger = facts["hash"], self.pools.get(facts["issuer"])
            forged = adopted.get(forger, {}).get(h, [None])[0]
            if forged is None or not begin <= forged <= end:
                continue
            at_relay, at_reader = (adopted[n].get(h, [None])[0] for n in ("relay", "reader"))
            if at_relay is None or at_reader is None:
                missing += 1
            else:
                relayed.append((1000 * (at_relay - forged), facts["slot"]))
                served.append((1000 * (at_reader - at_relay), facts["slot"]))
        return relayed, served, missing

    def forked(self):
        """Producer chains that extend the relay's chain by different blocks, one of them by
        more: (relay height, longer producer, its chain, other producer, its chain)."""
        relay = self.hashes("relay")
        height = len(relay)
        chains = {name: self.observers[name].snapshot() for name in self.producers}
        if not all(len(c) > height and c[height - 1]["hash"] == relay[-1] for c in chains.values()):
            return None
        bad, good = sorted(self.producers, key=lambda name: -len(chains[name]))
        longer, shorter = chains[bad], chains[good]
        if (not len(shorter) < len(longer) <= height + self.args.k - 2
                or longer[height]["hash"] == shorter[height]["hash"]):
            return None
        return height, bad, longer, good, shorter

    def deliver_held(self, name):
        for link in self.links[name]:
            link.release()

    def serves(self, block):
        """What the relay sends for `block` over BlockFetch, or None."""
        try:
            with reference.Client(RELAY_PORT, self.args.magic) as client:
                return b"".join(client.fetch(chain_point(block), chain_point(block))) or None
        except (reference.Failure, OSError):
            return None

    def log_lines(self, offset, port):
        """Lines of the relay's log after `offset` that tell of a fault, or of fetching from
        the producer link `port`."""
        with open(self.nodes["relay"].log, "rb") as log_file:
            log_file.seek(offset)
            lines = log_file.read().decode(errors="replace").splitlines()
        words = ("fail", "invalid", "mismatch", "violat", "reject", "error", "body hash")
        return [line[:400] for line in lines
                if any(word in line.lower() for word in words)
                or f":{port}" in line and "blockfetch" in line.lower()][:12]

    def bad_body(self):
        """A preferred branch arrives with a changed first block while a shorter valid branch
        waits; later the preferred branch arrives unchanged."""
        oracle, refused, alternative, reader_alternative, genuine, reader_genuine = names = (
            "the delivered body contradicted its authentic header",
            "the relay did not adopt or serve the altered block",
            "the relay took the valid alternative without another block",
            "the reader took the valid alternative",
            "the relay took the genuine preferred branch afterwards",
            "the reader took the genuine preferred branch")
        self.verdicts.update(dict.fromkeys(names, False))
        if not self.warm_up():
            return
        for gate in self.gates.values():
            gate.headers, gate.bodies = set(), False  # nothing new reaches the relay
        self.pause(1)  # what was on its way arrives
        if not (fork := self.wait(self.forked, 40)):
            self.extra["error"] = "the producers did not fork at the relay's tip in time"
            return
        height, bad, longer, good, shorter = fork
        x, y = self.gates[bad], self.gates[good]
        first, tip = longer[height]["hash"], shorter[-1]["hash"]
        self.extra = {"preferred": bad, "alternative": good,
                      "branch_blocks": {bad: len(longer) - height, good: len(shorter) - height},
                      "altered_slot": longer[height]["slot"]}
        # The longer branch first: the relay asks for its blocks, which wait.
        asked = x.fetches
        x.headers = {b["hash"] for b in longer}
        self.deliver_held(bad)
        if not self.wait(lambda: x.fetches > asked, 15):
            self.extra["error"] = "the relay did not ask for the longer branch"
            return
        y_asked = y.fetches
        y.headers = {b["hash"] for b in shorter}
        self.deliver_held(good)
        self.wait(lambda: {b["hash"] for b in shorter[height:]} <= y.announced, 5)
        self.pause(1)  # the relay learns of the shorter branch while the longer is in flight
        self.extra["alternative_requested_before_fault"] = y.fetches > y_asked
        self.extra["relay_height_before_fault"] = [height, len(self.hashes("relay"))]
        log_offset = self.nodes["relay"].log.stat().st_size
        # The fault: the first block of the longer branch arrives with another body.
        x.alter, x.bodies = first, True
        self.step(f"the altered block goes to the relay; {bad} has "
                  f"{len(longer) - height} new blocks, {good} {len(shorter) - height}")
        self.deliver_held(bad)
        if not self.wait(lambda: x.altered_at, 10):
            self.extra["error"] = "the altered block never went to the relay"
            return
        self.pause(1)  # the relay rejects it
        claimed, sent = peers.claimed_body_hash(x.genuine), peers.altered(x.genuine)
        self.verdicts[oracle] = (claimed == peers.body_hash(x.genuine) != peers.body_hash(sent)
                                 and peers.block_info(sent)["hash"] == first)
        self.extra["oracle"] = {"claimed_body_hash": claimed.hex(),
                                "altered_body_hash": peers.body_hash(sent).hex()}
        relay, reader = self.observers["relay"], self.observers["reader"]
        self.verdicts[refused] = (first not in relay.adopted and first not in reader.adopted
                                  and self.serves(longer[height]) is None)
        # The shorter branch is now the best valid one. No new block reaches the relay.
        released = time.monotonic()
        y.bodies = True
        self.deliver_held(good)
        took = self.wait(lambda: self.hashes("relay")[-1:] == [tip], 15)
        self.step(f"the relay {'took' if took else 'did not take'} the alternative")
        self.verdicts[reader_alternative] = bool(
            self.wait(lambda: self.hashes("reader")[-1:] == [tip], 10))
        self.pause(3)
        self.verdicts[alternative] = bool(took) and self.hashes("relay")[-1:] == [tip]
        self.extra["withheld_blocks"] = {name: len(self.hashes(name)) - len(chain)
                                         for name, chain in ((bad, longer), (good, shorter))}
        if took:
            adopted_at = relay.adopted[tip][-1]
            self.extra.update(
                alternative_after_altered_ms=round(1000 * (adopted_at - x.altered_at[0])),
                alternative_after_its_bodies_ms=round(1000 * (adopted_at - released)))
            if tip in reader.adopted:
                self.extra["reader_after_relay_ms"] = round(
                    1000 * (reader.adopted[tip][-1] - adopted_at))
        # Genuine recovery: the alternative stops; the preferred branch comes unchanged.
        self.nodes.pop(good).stop()
        released = time.monotonic()
        x.headers, x.alter = None, None
        self.deliver_held(bad)
        self.step(f"{bad} serves its branch unchanged, {good} is stopped")

        def recovered(name):
            chain = self.observers[name].snapshot()
            return (any(b["hash"] == first for b in chain)
                    and follows(relation(chain, self.observers[bad].snapshot())))
        alone = bool(self.wait(lambda: recovered("relay"), ALONE))
        if not alone:  # reset the connections: a new one starts afresh
            self.step(f"not on the same connections in {ALONE} s: reset them")
            for link in self.links[bad]:
                link.down()
                link.up()
        self.verdicts[genuine] = alone or bool(self.wait(lambda: recovered("relay"), RECOVERY))
        relay_s = time.monotonic() - released
        self.step(f"the relay {'has' if self.verdicts[genuine] else 'has not'} the genuine "
                  f"branch after {relay_s:.1f} s")
        self.verdicts[reader_genuine] = bool(self.wait(lambda: recovered("reader"), 30))
        self.pause(5)
        to_preferred = self.links[bad][0]  # the relay's own connections to the preferred one
        self.extra.update(genuine_branch_s=round(relay_s, 2), genuine_branch_needed_reset=not alone,
                          altered_copies_sent=len(x.altered_at),
                          relay_connects_after_fault_s=[
                              round(t - x.altered_at[0], 2)
                              for t in to_preferred.opened if t > x.altered_at[0]],
                          relay_log=self.log_lines(log_offset, 4000 + self.producers.index(bad) + 1))

    def served(self):
        """The relay serves, byte for byte, the blocks that the producers forged: the reference
        node has them from the producers, over links that nothing changes."""
        chain = self.observers["relay"].snapshot()
        forged, sent = self.observers["reference"].wire, []
        if chain:
            try:
                with reference.Client(RELAY_PORT, self.args.magic) as client:
                    sent = list(client.fetch(chain_point(chain[0]), chain_point(chain[-1])))
            except (reference.Failure, OSError) as error:
                self.extra["fetch_error"] = str(error)
        self.verdicts["the relay serves the stock bytes of its whole chain"] = (
            0 < len(chain) == len(sent)
            and all(block == forged.get(facts["hash"]) for facts, block in zip(chain, sent)))

    def report(self):
        chains = {name: observer.snapshot() for name, observer in self.observers.items()}
        reference_chain, relay = chains["reference"], chains["relay"]
        blocks = {}
        for observer in self.observers.values():
            with observer.lock:
                blocks.update(observer.blocks)
        heights, slots = {}, {}
        for facts in blocks.values():
            heights.setdefault(facts["block"], set()).add(facts["hash"])
            slots.setdefault(facts["slot"], set()).add(facts["hash"])
        nodes = {}
        for name, chain in chains.items():
            observer = self.observers[name]
            nodes[name] = {**relation(chain, reference_chain), "rollbacks": len(observer.rollbacks),
                           "deepest_rollback": max(observer.rollbacks, default=0),
                           "slowest_switch_ms": round(1000 * max(observer.switch_seconds, default=0)),
                           "unfinished_switch": observer.switching is not None,
                           "tip": chain[-1]["hash"] if chain else None}
        # A winner is selected when the relay adopts it for the last time; the reader takes
        # it from the last adoption of the relay before its own.
        adopted = {name: observer.adopted for name, observer in self.observers.items()}
        forged, served = [], []
        for facts in reference_chain:
            forger = self.pools.get(facts["issuer"])
            h = facts["hash"]
            relayed = adopted["relay"].get(h, [])
            if forger and h in adopted[forger] and relayed:
                forged.append((1000 * (relayed[-1] - adopted[forger][h][0]), facts["slot"]))
            got = adopted["reader"].get(h, [None])[0]
            if got and (sent := [t for t in relayed if t <= got]):
                served.append((1000 * (got - sent[-1]), facts["slot"]))
        eras = [reference.ERA_NAMES[b["era"]] for b in reference_chain]
        report = {
            "blocks": {"chain": len(reference_chain), "seen": len(blocks),
                       "by_era": {era: eras.count(era) for era in dict.fromkeys(eras)},
                       "competing_heights": sum(len(s) > 1 for s in heights.values()),
                       "slot_battles": sum(len(s) > 1 for s in slots.values()),
                       "by_producer": {name: sum(self.pools.get(b["issuer"]) == name
                                                 for b in reference_chain)
                                       for name in self.producers}},
            "nodes": nodes,
            "latency_ms": {"forged_to_relay": spread(forged), "relay_to_reader": spread(served)},
        }
        checks = {"reader follows the relay": follows(relation(chains["reader"], relay))
                  and bool(relay),
                  # Praos never adopts a shorter chain: a rollback comes with its replacement.
                  "relay and reader switch only to chains at least as long": all(
                      not nodes[n]["unfinished_switch"] and nodes[n]["slowest_switch_ms"] < 5000
                      for n in ("relay", "reader"))}
        if self.args.scenario == "silent":
            # The other producer's blocks forged while producer 1 withheld its bodies.
            other = self.observers[self.producers[1]].adopted
            meanwhile = [h for h, facts in list(self.observers[self.producers[1]].blocks.items())
                         if self.pools.get(facts["issuer"]) == self.producers[1]
                         and SILENT[0] + 2 <= facts["slot"] < SILENT[1] - 2]
            checks["the relay kept following while bodies were withheld"] = any(
                h in adopted["relay"] and adopted["relay"][h][0] - other[h][0] < 5
                for h in meanwhile)
        if self.args.seconds >= self.args.conway_epoch * self.args.epoch + 10:
            checks["the chain reached Conway"] = bool(eras) and eras[-1] == "Conway"
        if self.args.producers > 1:
            checks["producers competed"] = report["blocks"]["competing_heights"] > 0
        split = False
        if self.args.scenario == "rollback":
            fork = {k: v for k, v in (self.fork or {}).items() if k != "majority"}
            report["rollback"] = fork
            checks["the fork reached the target depth"] = "healed_at_s" in (self.fork or {})
            if "healed_at_s" in (self.fork or {}):
                switched = any(b["hash"] in self.fork["majority"] for b in relay)
                split = self.fork["depth"] > self.args.k
                fork["relay_switched"] = switched
                checks[f"the relay {'keeps its branch beyond' if split else 'switches within'} "
                       "k blocks"] = switched != split
        if not split:
            checks["the relay follows the reference chain"] = follows(relation(relay,
                                                                               reference_chain))
        if self.args.tx:
            report["tx"] = self.tx
            checks["a stock producer forged the transaction sent to the relay"] = bool(
                self.tx and "included" in self.tx)
        if self.args.scenario in STEPPED:
            report[self.args.scenario] = self.extra
            checks.update(self.verdicts)
        return report, checks

    def quiesce(self):
        """Stop the producers and let the last blocks arrive."""
        for name in self.producers:
            if name in self.nodes:
                self.nodes.pop(name).stop()
        time.sleep(3)

    def follow(self):
        """`marrow follow` from the relay; it must end at the relay's tip."""
        relay = self.observers["relay"].snapshot()
        result = self.marrow("follow", "--peer", f"127.0.0.1:{RELAY_PORT}",
                             "--database-path", self.run / "follow")
        tip = result.get("output", {}).get("tip") or {}
        result["pass"] = bool(relay) and tip.get("hash") == relay[-1]["hash"]
        return result

    def replay(self):
        """`marrow replay` of the reader's immutable blocks; its tip must be on the chain."""
        result = self.marrow("replay", self.run / "reader/db/immutable")
        seen = result.get("output", {})
        chain = self.observers["reader"].snapshot()
        height = seen.get("height", 0)
        result["pass"] = (0 < height <= len(chain)
                          and seen.get("tip", {}).get("hash") == chain[height - 1]["hash"])
        return result

    def execute(self):
        self.make_genesis()
        if self.args.marrow:
            self.prepare_marrow()
        self.plan()
        marrow = {}
        if self.args.marrow:
            self.write_manifest()
            marrow["check-config"] = self.check_config()
        # The relay first: the other nodes then find it at their first attempt. A node opens
        # its sockets at the system start, slot 0, not before.
        self.nodes["relay"].start()
        self.listening("relay", RELAY_PORT)
        for name, node in self.nodes.items():
            if name != "relay":
                node.start()
        self.observe()
        log(f"{', '.join(self.nodes)} started at slot {max(0, int(time.time() - self.start))}")
        self.drive()
        self.quiesce()
        if self.args.scenario in STEPPED:
            self.served()
        report, checks = self.report()
        if self.args.marrow:
            marrow["follow"] = self.follow()
        for observer in self.observers.values():
            observer.stop()
        for node in self.nodes.values():
            node.stop()
        if self.args.marrow:
            marrow["replay"] = self.replay()
            report["marrow"] = marrow
            for name, result in marrow.items():
                checks[f"marrow {name}"] = result["pass"]
        return report, checks

    def listening(self, name, port):
        """Wait until the started node `name` accepts connections on `port`."""
        deadline = time.monotonic() + 30
        while True:
            status = self.nodes[name].process.poll()
            if status is not None:
                raise NodeExit(name, status)
            try:
                socket.create_connection(("127.0.0.1", port), timeout=1).close()
                return
            except OSError:
                if time.monotonic() > deadline:
                    raise Failure(f"{name} does not listen on port {port}")
                time.sleep(0.05)

    def close(self):
        for observer in self.observers.values():
            observer.stop()
        for node in self.nodes.values():
            node.stop()

    def log_tails(self):
        for folder in sorted(self.run.iterdir()):
            path = folder / "node.log"
            if path.is_file():
                tail = path.read_text(errors="replace").splitlines()[-25:]
                log(f"end of {folder.name}/node.log:\n" + "\n".join(tail))

    def keep(self, target, report):
        """Copy the public files of the run: configurations, genesis, manifest and logs.
        Keys, sockets and databases are never copied."""
        target.mkdir(parents=True, exist_ok=True)
        for path in self.config.glob("*.json"):
            shutil.copyfile(path, target / path.name)
        for path in self.run.glob("*/node.log"):
            shutil.copyfile(path, target / f"{path.parent.name}.log")
        if self.args.marrow and self.marrow_manifest.is_file():
            shutil.copyfile(self.marrow_manifest, target / "manifest.json")
        (target / "report.json").write_text(json.dumps(report, indent=1) + "\n")


def isolate(run):
    """The network and folder of a run inside its namespaces: loopback only, a tmpfs at `run`
    that goes away with them, no capabilities and a private umask."""
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.mount(b"tmpfs", os.fsencode(run), b"tmpfs", 0, b"mode=700,size=4g"):
        raise Failure(f"cannot mount a tmpfs: {os.strerror(ctypes.get_errno())}")
    # --keep-caps made the capabilities ambient; the nodes and the CLI get none.
    libc.prctl(47, 4, 0, 0, 0)  # PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL
    os.umask(0o077)  # the node refuses keys that others can read


def inside(args, run):
    """Runs in the private namespaces."""
    isolate(run)
    cluster = Cluster(args, run, *pinned_inputs())
    header = {"relay": args.relay, "producers": args.producers, "scenario": args.scenario,
              "k": args.k, "f": args.f, "epoch_slots": args.epoch,
              "conway_epoch": args.conway_epoch, "magic": args.magic,
              "delay_ms": round(1000 * args.delay), "seconds": args.seconds or None,
              "node": f"cardano-node {NODE_RELEASE}"}
    report, checks, status = {}, {}, 125
    try:
        report, checks = cluster.execute()
        status = 0 if all(checks.values()) else 1
    except NodeExit as error:
        log(str(error))
        cluster.log_tails()
        if error.name == "relay" and args.relay == "marrow":
            checks, status = {**cluster.verdicts, "marrow run stays up": False}, 1
            report = {"error": str(error), "relay_log": cluster.nodes["relay"].log.read_text(
                errors="replace")[-4000:]}
            if args.scenario in STEPPED:
                report[args.scenario] = cluster.extra
    except Stop as stop:
        status = 128 + stop.signum
        log(f"stopped by signal {stop.signum}")
    except (Failure, OSError, subprocess.SubprocessError, ValueError, KeyError) as error:
        report["error"] = f"{type(error).__name__}: {error}"
        log(f"failed: {type(error).__name__}: {error}")
        cluster.log_tails()
    finally:
        for signum in SIGNALS:
            signal.signal(signum, signal.SIG_IGN)
        cluster.close()
    report = {"harness": header, **report, "checks": checks, "pass": status == 0}
    if args.keep and cluster.config.is_dir():
        cluster.keep(args.keep.resolve(), report)
    if status in (0, 1):
        print(json.dumps(report, indent=1), flush=True)
    return status


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--relay", choices=("stock", "marrow"), default="stock")
    parser.add_argument("--marrow", type=Path, help="marrow binary or release prefix")
    parser.add_argument("--producers", type=int, choices=(1, 2, 3), default=2)
    parser.add_argument("--scenario", default="baseline",
                        choices=("baseline", "slow-bodies", "silent", "rollback", *STEPPED))
    parser.add_argument("--seconds", type=float,
                        help="run time after slot 0 (default: 100, or 60 without a transaction;"
                        " not for the step-by-step scenarios)")
    parser.add_argument("--k", type=int, help="security parameter (default 10, rollback 5)")
    parser.add_argument("--f", type=float, default=0.5, help="active slots coefficient")
    parser.add_argument("--epoch", type=int,
                        help="epoch length in slots (default 4 k / f, rollback 200)")
    parser.add_argument("--conway-epoch", type=int, default=1,
                        help="first Conway epoch (default 1; 0: from genesis)")
    parser.add_argument("--magic", type=int, default=4242)
    parser.add_argument("--delay", type=float, default=0.02,
                        help="one-way delay of each producer link in seconds")
    parser.add_argument("--depth", type=int, help="rollback: relay branch length (default k)")
    parser.add_argument("--no-tx", dest="tx", action="store_false")
    parser.add_argument("--keep", type=Path, help="copy configurations, genesis, manifest, "
                        "logs and report to DIR (never keys)")
    args = parser.parse_args(argv)
    if args.relay == "marrow" and not args.marrow:
        parser.error("--relay marrow needs --marrow")
    if args.magic in PUBLIC_MAGICS:
        parser.error("use a private network magic")
    if args.scenario == "rollback":
        args.producers, args.tx = 3, False
    elif args.scenario in STEPPED:
        args.producers, args.tx = 2, False
    args.k = args.k or (5 if args.scenario == "rollback" else 10)
    args.depth = args.depth or args.k
    args.epoch = args.epoch or (200 if args.scenario == "rollback" else round(4 * args.k / args.f))
    conway_at = args.conway_epoch * args.epoch
    args.tx_after = max(TX_AFTER, conway_at + 5)
    args.seconds = args.seconds or (args.tx_after + 40 if args.tx else
                                    90 if args.scenario == "rollback" else max(60, conway_at + 30))
    if args.tx and args.seconds <= args.tx_after:
        parser.error(f"a transaction needs --seconds beyond {args.tx_after}")
    if args.scenario in STEPPED:
        args.seconds = 0  # each step has its own limit
    return args


def main(argv):
    args = parse_args(argv)
    if MOUNT_MARK in os.environ:
        return inside(args, Path(os.environ.pop(MOUNT_MARK)))
    pinned_inputs()  # fetches the inputs once, while there is still a network
    mount = tempfile.mkdtemp(prefix="marrow-cluster.")
    try:
        if subprocess.run([*UNSHARE, "true"]).returncode:
            log("cannot make private user, network, mount and pid namespaces")
            return 125
        return subprocess.run([*UNSHARE, sys.executable, os.path.abspath(__file__), *argv],
                              env={**os.environ, MOUNT_MARK: mount}).returncode
    finally:
        os.rmdir(mount)


if __name__ == "__main__":
    for signum in SIGNALS:
        signal.signal(signum, interrupt)
    try:
        sys.exit(main(sys.argv[1:]))
    except Stop as stop:
        sys.exit(128 + stop.signum)
