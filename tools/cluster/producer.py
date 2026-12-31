#!/usr/bin/env python3
"""A bench for a block producer on a private stock network (P1).

    producer.py [--node VERSION] [--adapter stock|marrow] [--producer PATH] [--signer PATH]
                [--signer-mode child|socket] [--topology p2p|legacy] [--slot SECONDS] [--keep DIR]
    producer.py --judge DIR/record.json [--fault NAME]...

Each run makes a new chain with `cardano-cli conway genesis create-testnet-data` of the release
--node, inside private user, network, mount and pid namespaces (loopback only, tmpfs): three pools
with new disposable keys, Conway and protocol version 10 from genesis, slots of 0.5 s, k = 10,
f = 0.5, epochs of 200 slots, KES periods of 100 slots. Two stock nodes run one pool each. The
program under test runs the third pool. Every link to it passes a proxy that never delivers
TxSubmission: a transaction submitted to it can reach the stock nodes only in a block. The
harness makes no random choice. cardano-cli takes no seed for its keys, so each run has new leader
schedules; the run takes its events from those schedules. A run takes about 7 minutes.

Launch contract of the program under test (--producer):
  stock   a cardano-node binary (default: the --node release).
  marrow  a marrow binary or release prefix. It also gets `--signer PATH` (--signer), or with
          --signer-mode socket the bench runs the signer on its own and the program gets
          `--signer-socket PATH` without the KES and VRF key files; and cluster.py's manifest of
          this network. It must name a producer flag on stderr and exit with status 2 to refuse
          the launch: then every check is "unavailable" (status 77).
  The bench starts `PATH run --config --topology --database-path --socket-path --host-addr
  --port --shelley-kes-key --shelley-vrf-key --shelley-operational-certificate`. The program
  must: serve node-to-node 14 and 15 on its port, and on its socket LocalStateQuery
  (node-to-client 19 for node 10, 23 for node 11) and LocalTxSubmission; write, in
  cardano-node's words, `Forged block in slot N` for each block that it forges and
  `Adopted block forged in slot N: HASH` for each that it adopts; stop within 20 s after
  SIGINT; start from its database after SIGKILL; take a new KES key and certificate at a
  start; and on SIGHUP read its key files again, as cardano-node does.

With --topology legacy the program's topology is a `Producers` file and its configuration has
`EnableP2P` false (node 10 only).

Events: in epoch 1, a stake change that moves about a third of the supply to the program's pool
(it counts from epoch 3), and a payment submitted only to the program four slots before a slot
that only it leads; in epoch 2, SIGKILL and restart right after a block of the program, then
SIGINT at the start of a slot that it does not lead and a start with a new KES key and a
certificate with the next issue number; in epoch 4, the three nodes are compared at one common
point.
In epoch 3 the program gets SIGHUP with its KES key file gone (with a socket signer, its
certificate), and again after two of its slots, with a new KES key and certificate.

Checks, over epochs 1 to 3 (cardano-cli has no schedule for epoch 0):
  leadership_schedule  each slot of the program's `query leadership-schedule` has its block on the
                       chain, lost a slot or height battle, or fell in a restart. No slot is
                       missed, no block is outside the schedule. The stock blocks fit theirs.
  adoption_and_state   both stock nodes adopt its blocks and build on them; the three nodes hold
                       one chain, one ledger state and chain state, and the ledger's blocks per
                       pool equal the chain's.
  payment              the payment is in a block of the program that the stock nodes hold.
  adoption_time        from the start of a slot to the adoption at each stock node: at most 1 s.
  restart              both stops end, the program is back within 60 s, and no slot has two blocks
                       of the program. A slot that it signs again after a forced stop passes only
                       if each signature gives the same block (the report counts such slots).
  kes_rotation         one certificate signs through two changes of the KES period; blocks with
                       the new certificate are adopted and the ledger holds its issue number.
  slot_battle          where the program and a stock pool both made a block for a slot, every node
                       holds the same winner. Where the next block shows that its maker had heard
                       of all of them, the block with the lower VRF output wins.
  stake_change         the program's share of the "set" stake and its slots rise in epoch 3.

stdout: one JSON report. The run also injects faults in a copy of its record (the kept
record.json) and judges it again: each fault must turn its check to "fail". --judge repeats this
on a kept record; --fault injects the named faults and judges once. Exit status: 0 all checks
pass and each fault is caught, 1 otherwise, 77 the program refused the launch, 125 the harness
fails.
"""
import argparse
import copy
import ctypes
import fcntl
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import traceback
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from hashlib import blake2b, sha256
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "reference"), str(HERE.parent / "state")]
import cluster  # noqa: E402  nodes, configurations and manifests of a private network
import n2c  # noqa: E402  tools/state/n2c.py: the state at a chosen point
import peers  # noqa: E402  proxies and chain observers
import reference  # noqa: E402  the pinned stock releases and BlockFetch

MOUNT_MARK = "MARROW_PRODUCER_RUN"  # inside the namespaces: the folder for the run's tmpfs
MAGIC = 42
K, F, EPOCH, KES_SLOTS = 10, 0.5, 200, 100
CHECKED = (1, 2, 3)
END_SLOT = 4 * EPOCH + 5
LEAD = 8  # seconds from the genesis to slot 0
# The program under test takes cluster.py's relay name: its manifest pins relay.json.
SUBJECT = "relay"
POOLS = ("stock1", "stock2", "subject")  # the genesis pools pool1, pool2 and pool3
STOCKS = POOLS[:2]
PORTS = {"stock1": 3001, "stock2": 3002, SUBJECT: cluster.RELAY_PORT}
TO_STOCK = {"stock1": 4101, "stock2": 4102}  # the program's links to the stock nodes
TO_SUBJECT = {"stock1": 4201, "stock2": 4202}  # their links to the program
TX_SUBMISSION = 4  # the mini-protocol number
CREATE = ("--pools", 3, "--stake-delegators", 3, "--utxo-keys", 2,
          "--total-supply", 30_000_000_000_000, "--delegated-supply", 10_000_000_000_000)
STOP_LIMIT = 20  # seconds for a stop after SIGINT
REJOIN_LIMIT = 60  # seconds from a stop until both stock nodes hold a new block of the program
ADOPT_LIMIT = 1.0  # seconds from the start of a slot to the adoption by a stock node
INCLUDE_LIMIT = 60  # seconds for a payment to reach a block
PAY_AHEAD = 4  # slots from the submission of the payment to the program's slot
TIE_SETTLE = 4  # slots after which a node has heard of every block of a slot


class Unmet(Exception):
    """The program under test fails a step without which the run cannot go on."""


def log(message):
    print(f"producer: {message}", file=sys.stderr, flush=True)


def key_flags(keys):
    return ["--shelley-kes-key", keys["kes"], "--shelley-vrf-key", keys["vrf"],
            "--shelley-operational-certificate", keys["opcert"]]


class Adapter:
    """cardano-node: `PATH run` with its run arguments and the three producer flags."""

    FORGED = re.compile(r"Forged block in slot (\d+)")
    ADOPTED = re.compile(r"Adopted block forged in slot (\d+): ([0-9a-f]{64})")

    def __init__(self, args):
        self.args = args

    def program(self, bench):
        """(binary, environment) of the program under test."""
        binary = self.args.producer or bench.node_bin
        return binary.resolve(), {"PATH": os.defpath, "HOME": str(bench.run / SUBJECT)}

    def flags(self, bench):
        return key_flags(bench.keys["subject"])

    def removable(self, keys):
        """The key file whose removal and SIGHUP stops the producer."""
        return keys["kes"]

    def planned(self, bench):
        """The node files of the network exist."""

    def keys_changed(self, bench):
        """The program has new key files, which it reads at its next start or SIGHUP."""

    def refusal(self, status, text):
        """The line of the program's log that refuses the launch, or None."""
        return None


class Marrow(Adapter):
    """Marrow: the same arguments and `--signer PATH`, or with `--signer-mode socket` only the
    certificate and `--signer-socket PATH` to a signer that the bench runs on its own; with
    cluster.py's manifest."""

    REFUSAL = re.compile(r"^marrow: (?:unsupported|unknown): flag --(?:shelley-kes-key|"
                         r"shelley-vrf-key|shelley-operational-certificate|signer)\b.*$", re.M)

    def program(self, bench):
        bench.prepare_marrow()
        return bench.marrow_bin, bench.marrow_env

    def flags(self, bench):
        if self.args.signer_mode == "child":
            return [*super().flags(bench), "--signer", self.args.signer]
        return ["--shelley-operational-certificate", bench.keys["subject"]["opcert"],
                "--signer-socket", bench.run / "signer.sock"]

    def removable(self, keys):
        # With a socket signer the node reads only the certificate.
        return keys["kes"] if self.args.signer_mode == "child" else keys["opcert"]

    def planned(self, bench):
        bench.write_manifest()
        if self.args.signer_mode == "socket":
            # Before slot 0: the signers of this journal have signed nothing.
            bench.signer_run("init", "--floor", "0")
            bench.serve_signer()

    def keys_changed(self, bench):
        if self.args.signer_mode == "socket":
            bench.serve_signer()

    def refusal(self, status, text):
        found = status == 2 and self.REFUSAL.search(text)
        return found.group(0) if found else None

ADAPTERS = {"stock": Adapter, "marrow": Marrow}


class Isolating(peers.Link):
    """A link that never delivers TxSubmission: a transaction crosses it only inside a block."""

    def verdict(self, stream, unit, from_target):
        return peers.HOLD if stream == TX_SUBMISSION else unit


class Watch(peers.Observer):
    """A node-to-node observer that also keeps each header's parent, VRF output and operational
    certificate."""

    def forward(self, content):
        super().forward(content)
        # [block, slot, previous, issuer, VRF key, [VRF output, proof], size, body hash,
        # [hot key, issue number, KES period, signature], version] in Babbage and Conway.
        body = peers.decode(content[1][2])[0][0]
        with self.lock:
            self.chain[-1].update(previous=body[2] and body[2].hex(), vrf=body[5][0].hex(),
                                  counter=body[8][1], kes_start=body[8][2], version=body[9])


class Bench(cluster.Cluster):
    """The network of one run and its record."""

    def __init__(self, args, run, stock, release):
        super().__init__(argparse.Namespace(
            producers=0, magic=MAGIC, conway_epoch=0, k=K, epoch=EPOCH,
            marrow=args.producer if args.adapter == "marrow" else None), run, stock, release, None)
        self.options = args
        self.adapter = ADAPTERS[args.adapter](args)
        self.listened = False
        self.signer = None  # a signer that runs on its own
        self.record = {
            "schema": "marrow-producer-bench/1", "adapter": args.adapter,
            "network": {"node": args.node, "magic": MAGIC, "slot_s": args.slot, "k": K, "f": F,
                        "epoch_slots": EPOCH, "kes_period_slots": KES_SLOTS,
                        "topology": args.topology, "signer": args.signer_mode},
            "pools": {}, "schedules": {}, "stake": {}, "payments": {}, "restarts": []}

    def manifest(self):
        document = super().manifest()
        document["profiles"][0]["reference"]["node"] = self.options.node
        return document

    # The network

    def make_genesis(self):
        """The release's `create-testnet-data` files on the time scale of the run. Slot 0 comes
        LEAD seconds after the rest of the setup, which can take long on a loaded host: the
        chain needs its first block in its first 3 k / f slots."""
        out = self.run / "testnet"
        self.cli("conway", "genesis", "create-testnet-data", *CREATE, "--testnet-magic", MAGIC,
                 "--out-dir", out)
        self.keys, self.ids = {}, {}
        for index, pool in enumerate(POOLS, 1):
            folder = out / f"pools-keys/pool{index}"
            self.keys[pool] = {name: folder / file for name, file in (
                ("kes", "kes.skey"), ("vrf", "vrf.skey"), ("opcert", "opcert.cert"),
                ("cold", "cold.skey"), ("counter", "opcert.counter"))}
            self.ids[pool] = self.cli("conway", "stake-pool", "id", "--cold-verification-key-file",
                                      folder / "cold.vkey", "--output-hex").strip()
        self.record["pools"] = self.ids
        files = {era: out / f"{era}-genesis.json"
                 for era in ("byron", "shelley", "alonzo", "conway")}
        shelley = json.loads(files["shelley"].read_bytes())
        byron = json.loads(files["byron"].read_bytes())
        self.start = int(time.time()) + LEAD
        shelley.update(systemStart=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.start)),
                       slotLength=self.options.slot, epochLength=EPOCH, securityParam=K,
                       activeSlotsCoeff=F, slotsPerKESPeriod=KES_SLOTS)
        shelley["protocolParams"]["protocolVersion"] = {"major": 10, "minor": 0}
        byron["protocolConsts"]["k"] = K
        byron["startTime"] = self.start
        files["shelley"].write_text(json.dumps(shelley))
        files["byron"].write_text(json.dumps(byron))
        self.config.mkdir()
        self.genesis = {}
        for era, source in files.items():
            path = self.config / source.name
            shutil.copyfile(source, path)
            digest = (self.cli("byron", "genesis", "print-genesis-hash", "--genesis-json", path)
                      if era == "byron" else
                      self.cli("hash", "genesis-file", "--genesis", path)).strip()
            self.genesis[era] = (path, digest)
        self.record["network"]["max_kes_evolutions"] = shelley["maxKESEvolutions"]

    def plan(self):
        """The stock nodes hear each other directly and the program over isolating links."""
        for pool, other in zip(STOCKS, STOCKS[::-1]):
            self.links[pool] = [Isolating(TO_STOCK[pool], PORTS[pool], 0),
                                Isolating(TO_SUBJECT[pool], PORTS[SUBJECT], 0)]
            self.stock_node(pool, PORTS[pool], [PORTS[other], TO_SUBJECT[pool]],
                            key_flags(self.keys[pool]))
        self.write_node(SUBJECT, [TO_STOCK[pool] for pool in STOCKS])
        if self.options.topology == "legacy":
            config = self.config / f"{SUBJECT}.json"
            config.write_text(json.dumps({**json.loads(config.read_bytes()), "EnableP2P": False},
                                         indent=1) + "\n")
            producers = [{"addr": "127.0.0.1", "port": TO_STOCK[pool], "valency": 1}
                         for pool in STOCKS]
            (self.config / f"{SUBJECT}-topology.json").write_text(
                json.dumps({"Producers": producers}, indent=1) + "\n")
        self.nodes[SUBJECT] = cluster.Node(SUBJECT, self.run / SUBJECT, [], self.environment)
        self.arm()
        self.adapter.planned(self)

    def arm(self):
        """The program's command line with its current keys."""
        config, topology = (self.config / f"{SUBJECT}{suffix}.json" for suffix in ("", "-topology"))
        self.nodes[SUBJECT].argv = [
            *self.run_argv(self.binary, SUBJECT, PORTS[SUBJECT], config, topology),
            *self.adapter.flags(self)]

    # A signer on its own

    def signer_flags(self):
        return ["--journal", self.run / "signer", "--instance", "bench", "--shelley-genesis",
                self.genesis["shelley"][0], "--shelley-operational-certificate",
                self.keys["subject"]["opcert"]]

    def signer_run(self, command, *flags):
        subprocess.run([self.options.signer, command, *flags, *self.signer_flags()], check=True,
                       env=self.environment, timeout=60)

    def serve_signer(self):
        """Run the signer on its own with the current keys, for the program's socket."""
        self.stop_signer()
        keys, path = self.keys["subject"], self.run / "signer.sock"
        path.unlink(missing_ok=True)
        with open(self.run / SUBJECT / "signer.log", "ab") as out:
            self.signer = subprocess.Popen(
                [self.options.signer, "serve", "--listen", path, "--peer-uid", str(os.getuid()),
                 "--shelley-vrf-key", keys["vrf"], "--shelley-kes-key", keys["kes"],
                 *self.signer_flags()], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=out, env=self.environment)
        deadline = time.monotonic() + 30  # also before the program runs, and while it is stopped
        while not path.exists():
            if self.signer.poll() is not None or time.monotonic() > deadline:
                raise cluster.Failure("the signer does not listen")
            time.sleep(0.01)

    def stop_signer(self):
        if self.signer:
            self.signer.kill()
            self.signer.wait()

    def close(self):
        super().close()
        self.stop_signer()

    def connects(self, name):
        try:
            socket.create_connection(("127.0.0.1", PORTS[name]), timeout=1).close()
            return True
        except OSError:
            return False

    def listens(self, name):
        return self.wait(lambda: self.connects(name), 60)

    def launch(self):
        subject = self.nodes[SUBJECT]
        # A Producers subscription that fails a dial tries again only 20 s later, as in
        # cardano-node. A producer that meanwhile forges more than k blocks alone can never join,
        # so with a legacy topology the stock nodes run first.
        first = STOCKS if self.options.topology == "legacy" else ()
        for name in first:
            self.nodes[name].start()
        deadline = time.monotonic() + 60  # self.wait would look for the program too
        while not all(self.connects(name) for name in first):
            if time.monotonic() > deadline:
                raise cluster.Failure("a stock node does not listen on its port")
            time.sleep(0.05)
        subject.start()
        try:  # a program that refuses its arguments exits at once: then no stock node starts
            status = subject.process.wait(timeout=1)
        except subprocess.TimeoutExpired:
            status = None
        if status is not None:
            raise cluster.NodeExit(SUBJECT, status)
        for name in STOCKS:
            if name not in first:
                self.nodes[name].start()
        if self.now() > 3 * K / F * self.options.slot:  # no block then: no chain at all
            raise cluster.Failure("the nodes started too late for the chain to begin")
        for name in self.nodes:
            if not self.listens(name):
                if name == SUBJECT:
                    raise Unmet("the program does not listen on its port")
                raise cluster.Failure(f"{name} does not listen on its port")
        self.listened = True
        for name in self.nodes:
            self.observers[name] = Watch(name, ("127.0.0.1", PORTS[name]), MAGIC)
            self.observers[name].start()

    # What the run reads

    def now(self):
        """Seconds since slot 0."""
        return time.time() - self.start

    def slot(self, seconds):
        return int(seconds / self.options.slot)

    def tip(self, name):
        chain = self.observers[name].snapshot()
        return chain[-1] if chain else None

    def reach(self, slot):
        """Wait until the chain of stock1 has a block at or after `slot`."""
        def reached():
            tip = self.tip("stock1")
            return tip and tip["slot"] >= slot

        if not self.wait(reached, max(0, slot * self.options.slot - self.now()) + 60):
            raise cluster.Failure(f"the chain did not reach slot {slot}")
        log(f"slot {slot} reached (epoch {slot // EPOCH})")

    def query(self, name, *argv):
        return self.cli("conway", "query", *argv, "--testnet-magic", MAGIC, "--socket-path",
                        self.socket(name))

    def utxo(self, name, address):
        return json.loads(self.query(name, "utxo", "--address", address, "--output-json"))

    def schedule(self, pool):
        text = self.query("stock1", "leadership-schedule", "--genesis", self.genesis["shelley"][0],
                          "--stake-pool-id", self.ids[pool], "--vrf-signing-key-file",
                          self.keys[pool]["vrf"], "--current", "--output-json")
        return sorted(entry["slotNumber"] for entry in json.loads(text))

    def epoch_facts(self, epoch):
        """The schedule and the "set" stake of each pool in `epoch`, from stock1."""
        self.reach(epoch * EPOCH + 4)
        with ThreadPoolExecutor(len(POOLS)) as executor:
            schedules = dict(zip(POOLS, executor.map(self.schedule, POOLS)))
        if any(slot // EPOCH != epoch for slots in schedules.values() for slot in slots):
            raise cluster.Failure(f"a schedule of epoch {epoch} has a slot of another epoch")
        stake = json.loads(self.query("stock1", "stake-snapshot", "--all-stake-pools",
                                      "--output-json"))["pools"]
        self.record["schedules"][str(epoch)] = schedules
        self.record["stake"][str(epoch)] = {pool: stake[self.ids[pool]]["stakeSet"]
                                            for pool in POOLS}
        log(f"epoch {epoch}: scheduled " +
            ", ".join(f"{pool} {len(slots)}" for pool, slots in schedules.items()))

    # Payments

    def address(self, payment, stake=None):
        argv = ["conway", "address", "build", "--payment-verification-key-file", payment,
                "--testnet-magic", MAGIC]
        if stake:
            argv += ["--stake-verification-key-file", stake]
        return self.cli(*argv).strip()

    def anchor(self):
        """A block of stock1's chain that no rollback removes."""
        chain = self.observers["stock1"].snapshot()
        return chain[max(0, len(chain) - K - 1)]

    def prepare_payment(self, utxo_key, receiver, amount):
        """A signed payment of `amount` lovelace (None: all but 10 ADA) from a genesis key.
        Returns the signed file and the transaction id."""
        folder, out = self.run / f"testnet/utxo-keys/{utxo_key}", self.run / f"tx-{utxo_key}"
        out.mkdir()
        sender = self.address(folder / "utxo.vkey")
        funds = self.utxo("stock1", sender)
        source = max(funds, key=lambda ref: funds[ref]["value"]["lovelace"])
        amount = amount or funds[source]["value"]["lovelace"] - 10_000_000
        self.cli("conway", "transaction", "build", "--testnet-magic", MAGIC, "--socket-path",
                 self.socket("stock1"), "--tx-in", source, "--tx-out", f"{receiver}+{amount}",
                 "--change-address", sender, "--out-file", out / "body")
        self.cli("conway", "transaction", "sign", "--tx-body-file", out / "body",
                 "--signing-key-file", folder / "utxo.skey", "--testnet-magic", MAGIC,
                 "--out-file", out / "signed")
        txid = self.cli("conway", "transaction", "txid", "--output-text", "--tx-file",
                        out / "signed").strip()
        return out / "signed", json.loads(txid)["txhash"] if txid.startswith("{") else txid

    def submit(self, signed, node):
        """Submit to `node`. Returns its refusal, or None."""
        try:
            result = subprocess.run(
                [self.cli_bin, "conway", "transaction", "submit", "--tx-file", signed,
                 "--testnet-magic", str(MAGIC), "--socket-path", self.socket(node)],
                capture_output=True, text=True, timeout=60)
        except subprocess.TimeoutExpired:
            return "no reply within 60 s"
        return result.stderr.strip()[-600:] if result.returncode else None

    def block_of(self, txid, since):
        """The hash of the block of stock1's chain after `since` that holds `txid`."""
        def found():
            with reference.Client(PORTS["stock1"], MAGIC) as client:
                for block in client.fetch(cluster.chain_point(since),
                                          cluster.chain_point(self.tip("stock1"))):
                    facts = peers.block_info(block)
                    if txid in facts["txs"]:
                        return facts["hash"]
            return None

        return self.wait(found, 10)

    def included(self, txid, receiver, since, limit):
        """(whether both stock nodes hold the output of `txid` within `limit` seconds, the hash
        of its block on stock1's chain or None)."""
        def held():
            return all(any(ref.startswith(txid) for ref in self.utxo(pool, receiver))
                       for pool in STOCKS)

        if not self.wait(held, limit):
            return False, None
        return True, self.block_of(txid, since)

    def move_stake(self):
        """Move nearly all of utxo1, via the stock nodes, to the delegator of the program's
        pool."""
        shelley = json.loads(self.genesis["shelley"][0].read_bytes())
        delegations = (((shelley.get("extraConfig") or {}).get("stakeCredentials") or {})
                       .get("data") or shelley["staking"]["stake"])  # stake key hash: pool id
        for folder in sorted((self.run / "testnet/stake-delegators").iterdir()):
            vkey = json.loads((folder / "staking.vkey").read_bytes())["cborHex"]
            key = bytes.fromhex(vkey)[2:]  # after the CBOR head 58 20
            if delegations.get(blake2b(key, digest_size=28).hexdigest()) == self.ids["subject"]:
                break
        else:
            raise cluster.Failure("no genesis delegator of the program's pool")
        receiver = self.address(folder / "payment.vkey", folder / "staking.vkey")
        since = self.anchor()
        signed, txid = self.prepare_payment("utxo1", receiver, None)
        for _ in range(3):  # a block that holds it can lose a slot battle, which drops it
            for pool in STOCKS:
                self.submit(signed, pool)
            _, block = self.included(txid, receiver, since, 20)
            if block:
                break
        else:
            raise cluster.Failure("the stake change did not reach a block")
        log(f"the stake change is in block {block[:16]}")
        self.record["payments"]["stake"] = {"tx": txid, "block": block}

    def own_slot(self, epoch):
        """Wait until PAY_AHEAD slots before a slot of `epoch` that the program leads and no
        stock pool does, with no slot of its own in those slots: a transaction submitted then
        goes into the block of that slot, which no slot battle removes. Returns the slot."""
        schedules = self.record["schedules"][str(epoch)]
        stock = set(schedules["stock1"]) | set(schedules["stock2"])
        mine = set(schedules["subject"])
        now = self.slot(self.now())
        free = [s for s in schedules["subject"]
                if s > now + PAY_AHEAD and s not in stock
                and not set(range(s - PAY_AHEAD, s)) & mine]
        if not free:
            raise cluster.Failure(f"no slot of epoch {epoch} is left for the payment")
        # Best without a stock leader just before or after it: no height battle either.
        slot = next((s for s in free if not {s - 1, s + 1} & stock), free[0])
        self.wait(lambda: self.slot(self.now()) >= slot - PAY_AHEAD,
                  max(0, (slot - PAY_AHEAD) * self.options.slot - self.now()) + 1)
        return slot

    def pay_program(self):
        """A payment that enters only through the program."""
        out = self.run / "receiver"
        out.mkdir()
        self.cli("conway", "address", "key-gen", "--verification-key-file", out / "pay.vkey",
                 "--signing-key-file", out / "pay.skey")
        receiver = self.address(out / "pay.vkey")
        signed, txid = self.prepare_payment("utxo2", receiver, 5_000_000)
        planned = self.own_slot(1)
        since = self.anchor()
        submitted = self.slot(self.now())
        refused = self.submit(signed, SUBJECT)
        held, block = (False, None) if refused else self.included(txid, receiver, since,
                                                                  INCLUDE_LIMIT)
        log(f"payment to the program at slot {submitted} (for slot {planned}): "
            + (f"refused: {refused}" if refused else f"block {str(block)[:16]}"))
        self.record["payments"]["subject"] = {
            "tx": txid, "slot_submitted": submitted, "slot_planned": planned, "error": refused,
            "block": block, "on_stock_nodes": held}

    # Stops

    def next_block(self, until):
        """Wait until a node holds a new block of the program, at most until slot `until`."""
        seen = set()
        for observer in self.observers.values():
            with observer.lock:
                seen.update(observer.blocks)
        while self.slot(self.now()) < until:
            self.check_alive()
            for name in self.observers:
                tip = self.tip(name)
                if tip and tip["issuer"] == self.ids["subject"] and tip["hash"] not in seen:
                    return
            time.sleep(0.005)

    def idle_slot(self, epoch):
        """Wait for the start of a slot of `epoch` that the program does not lead: after a stop
        then, the program cannot sign a slot twice with its old and its new key (cardano-node
        signs the current slot again after a quick restart)."""
        mine = set(self.record["schedules"][str(epoch)]["subject"])
        slot = next(s for s in range(self.slot(self.now()) + 1, (epoch + 1) * EPOCH)
                    if s not in mine)
        time.sleep(max(0, slot * self.options.slot - self.now()))

    def restart(self, kind):
        """Stop the program (forced: SIGKILL; orderly: SIGINT) and start it again from its
        database, after an orderly stop with a new KES key and certificate. Wait until both
        stock nodes hold a new block of the program."""
        node = self.nodes[SUBJECT]
        at = self.now()
        node.process.send_signal(signal.SIGKILL if kind == "forced" else signal.SIGINT)
        try:
            status = node.process.wait(timeout=STOP_LIMIT)
        except subprocess.TimeoutExpired:
            status = None
            node.process.kill()
            node.process.wait()
        self.record["restarts"].append({"kind": kind, "at": round(at, 3), "exit_status": status,
                                        "stop_s": round(self.now() - at, 3)})
        stopped = self.slot(at)
        log(f"{kind} stop at slot {stopped}: status {status}")
        node.log.rename(node.folder / f"node.log.{len(self.record['restarts'])}")
        if kind == "orderly":
            self.rotate()
        node.start()
        if not self.listens(SUBJECT):
            raise Unmet("the program does not listen after its restart")

        def back():
            return all(any(block["issuer"] == self.ids["subject"] and block["slot"] > stopped
                           for block in self.observers[pool].snapshot()) for pool in STOCKS)

        held = self.wait(back, REJOIN_LIMIT)
        log(f"the program {'is back' if held else 'is not back'} at slot {self.slot(self.now())}")

    def issue(self, name):
        """A new KES key and its certificate of the current KES period, with the next issue
        number of the pool's counter file, in a new folder `name`. Returns the folder, the period
        and the number."""
        keys, out = self.keys["subject"], self.run / name
        out.mkdir()
        period = self.slot(self.now()) // KES_SLOTS
        self.cli("conway", "node", "key-gen-KES", "--verification-key-file", out / "kes.vkey",
                 "--signing-key-file", out / "kes.skey")
        self.cli("conway", "node", "issue-op-cert", "--kes-verification-key-file",
                 out / "kes.vkey", "--cold-signing-key-file", keys["cold"],
                 "--operational-certificate-issue-counter-file", keys["counter"],
                 "--kes-period", period, "--out-file", out / "opcert.cert")
        certificate = json.loads((out / "opcert.cert").read_bytes())["cborHex"]
        # [[hot key, issue number, KES period, signature], cold key]
        return out, period, peers.decode(bytes.fromhex(certificate))[0][0][1]

    def rotate(self):
        """Start the program's next run with a new KES key and certificate."""
        out, period, counter = self.issue("rotation")
        self.keys["subject"] = {**self.keys["subject"], "kes": out / "kes.skey",
                                "opcert": out / "opcert.cert"}
        self.arm()
        self.adapter.keys_changed(self)
        self.record["rotation"] = {"kes_period": period, "counter": counter,
                                   "at": round(self.now(), 3)}

    def reload(self, epoch):
        """Stop the program's forging with SIGHUP once a key file is gone, then start it again
        with SIGHUP and a new certificate, without a restart."""
        mine = self.record["schedules"][str(epoch)]["subject"]
        self.idle_slot(epoch)
        node = self.nodes[SUBJECT]
        gone = self.adapter.removable(self.keys["subject"])
        hidden = gone.with_name(gone.name + ".away")
        disabled = self.slot(self.now())
        gone.rename(hidden)
        node.process.send_signal(signal.SIGHUP)
        log(f"{gone.name} removed and SIGHUP at slot {disabled}")
        later = [slot for slot in mine if slot > disabled + 1]  # off until two of them passed
        if len(later) < 2:
            raise cluster.Failure(f"too few slots of epoch {epoch} are left for the reload")
        self.wait(lambda: self.slot(self.now()) > later[1] + 1,
                  max(0, (later[1] + 2) * self.options.slot - self.now()) + 1)
        hidden.rename(gone)
        out, period, counter = self.issue("reload")
        keys = self.keys["subject"]
        (out / "kes.skey").replace(keys["kes"])
        (out / "opcert.cert").replace(keys["opcert"])
        self.adapter.keys_changed(self)
        enabled = self.slot(self.now())
        node.process.send_signal(signal.SIGHUP)
        self.record["reload"] = {"disabled": disabled, "enabled": enabled, "counter": counter,
                                 "kes_period": period}

        def back():
            return all(any(block["issuer"] == self.ids["subject"] and block.get("counter") == counter
                           for block in self.observers[pool].snapshot()) for pool in STOCKS)

        held = self.wait(back, REJOIN_LIMIT)
        log(f"SIGHUP with a new certificate at slot {enabled}: the program "
            + ("forges again" if held else "does not forge again"))

    # The end

    def compare_states(self):
        """The ledger state, chain state, blocks per pool and certificate issue number of the
        three nodes at one common tip."""
        def common():
            tips = [self.tip(name) for name in self.nodes]
            return all(tips) and len({tip["hash"] for tip in tips}) == 1 and tips[0]

        if not (point := self.wait(common, 30)):
            log("the three nodes have no common tip")
            return
        state = {"point": point["hash"], "ledger": {}, "chain_dep": {}, "blocks_made": {},
                 "counters": {}, "error": None}
        version = 23 if self.options.node.startswith("11.") else 19
        clients = {}
        try:
            for pool in POOLS:  # hold the point on each node first: soon it is k blocks old
                name = SUBJECT if pool == "subject" else pool
                client = n2c.Client(self.socket(name), MAGIC, timeout=60, version=version)
                clients[pool] = name, client
                client.send(n2c.STATE_QUERY,  # MsgReAcquire of the point
                            [6, [point["slot"], bytes.fromhex(point["hash"])]])
                if (reply := n2c.decode(client.receive(n2c.STATE_QUERY))) != [1]:
                    raise n2c.Bad(f"{pool} has no state at the common point: {reply}")
            for pool, (name, client) in clients.items():
                ledger = client.current_cbor("Conway", n2c.NEW_EPOCH_STATE)
                chain_dep = client.current_cbor("Conway", n2c.CHAIN_DEP_STATE)
                epoch, previous, current = n2c.decode(ledger)[:3]  # NewEpochState
                state["ledger"][pool] = sha256(ledger).hexdigest()
                state["chain_dep"][pool] = sha256(chain_dep).hexdigest()
                state["blocks_made"][pool] = {
                    "epoch": epoch, "previous": {k.hex(): n for k, n in previous.items()},
                    "current": {k.hex(): n for k, n in current.items()}}
                counters = json.loads(self.query(name, "protocol-state"))["oCertCounters"]
                state["counters"][pool] = counters.get(self.ids["subject"])
        except (OSError, n2c.Bad, cluster.Failure, subprocess.TimeoutExpired, ValueError,
                KeyError) as error:
            state["error"] = str(error)[-400:]
        finally:
            for _, client in clients.values():
                client.socket.close()
        self.record["state"] = state

    def gather(self):
        """The observers' chains, blocks and adoption times, and the program's forged slots."""
        zero = time.monotonic() - self.now()
        blocks, chains, adopted = {}, {}, {}
        for observer in self.observers.values():
            observer.stop()
        for name, observer in self.observers.items():
            observer.join(5)
            pool = "subject" if name == SUBJECT else name
            with observer.lock:
                blocks.update(observer.blocks)
                chains[pool] = [block["hash"] for block in observer.chain]
                adopted[pool] = {h: round(times[0] - zero, 4)
                                 for h, times in observer.adopted.items()}
        folder = self.run / SUBJECT
        logs = [*sorted(folder.glob("node.log.*"), key=lambda path: int(path.suffix[1:])),
                folder / "node.log"]
        texts = [(launch, path.read_text(errors="replace"))
                 for launch, path in enumerate(logs) if path.is_file()]
        forged = [[int(slot), launch] for launch, text in texts
                  for slot in self.adapter.FORGED.findall(text)]
        named = [[int(slot), h, launch] for launch, text in texts
                 for slot, h in self.adapter.ADOPTED.findall(text)]
        self.record.update(blocks=blocks, chains=chains, adopted=adopted, forged=forged,
                           named=named, tx_segments_held=sum(
                               link.held for links in self.links.values() for link in links))

    def scenario(self):
        self.epoch_facts(1)
        self.move_stake()
        self.pay_program()
        self.epoch_facts(2)
        self.reach(2 * EPOCH + 20)
        self.next_block(2 * EPOCH + 60)  # the forced stop comes right after a block
        self.restart("forced")
        self.reach(2 * EPOCH + KES_SLOTS)  # after two changes of the KES period
        self.idle_slot(2)
        self.restart("orderly")
        self.epoch_facts(3)
        self.reload(3)
        self.reach(END_SLOT)
        self.compare_states()

    def execute(self):
        self.binary, self.environment = self.adapter.program(self)
        self.record["program_sha256"] = reference.sha256(self.binary)
        self.make_genesis()
        self.plan()
        self.launch()
        self.scenario()

    def failed(self, message):
        """The program stopped or did not serve: it refused the launch, or it failed."""
        node = self.nodes[SUBJECT]
        status = node.process.poll()
        text = node.log.read_text(errors="replace") if node.log.is_file() else ""
        if not self.listened and (line := self.adapter.refusal(status, text)):
            self.record["refused"] = line
            log(f"the program refused the launch: {line}")
        else:
            reason = message if status is None else f"the program stopped with status {status}"
            self.record["crashed"] = {"reason": reason, "log": text[-3000:]}
            log(f"the program failed: {reason}")

    def keep(self, target, report):
        """Public files only: configurations, genesis, manifest, logs, record and report."""
        target.mkdir(parents=True, exist_ok=True)
        for path in self.config.glob("*.json"):
            shutil.copyfile(path, target / path.name)
        for path in self.run.glob("*/node.log*"):
            name = "subject" if path.parent.name == SUBJECT else path.parent.name
            shutil.copyfile(path, target / f"{name}{path.name.removeprefix('node')}")
        if self.options.adapter == "marrow" and self.marrow_manifest.is_file():
            shutil.copyfile(self.marrow_manifest, target / "manifest.json")
        (target / "record.json").write_text(json.dumps(self.record) + "\n")
        (target / "report.json").write_text(json.dumps(report, indent=1) + "\n")


# The judge: a pure function of a record.


class Facts:
    """What several checks read from a record."""

    def __init__(self, record):
        network = record["network"]
        self.record, self.epoch, self.slot_s = record, network["epoch_slots"], network["slot_s"]
        self.blocks = record["blocks"]
        self.pool = record["pools"]["subject"]
        self.chain = record["chains"]["stock1"]
        self.on_chain = set(self.chain)
        self.at_slot = {self.blocks[h]["slot"]: h for h in self.chain}
        self.mine = [h for h in self.chain if self.blocks[h]["issuer"] == self.pool]
        self.held = defaultdict(set)  # slot: each block of the program that any node held
        for h, block in self.blocks.items():
            if block["issuer"] == self.pool:
                self.held[block["slot"]].add(h)
        self.forged = Counter(slot for slot, _ in record["forged"])
        # The slots without a key file, and those in which the new signer can start.
        without = record.get("reload")
        self.off = range(without["disabled"] + 1, without["enabled"] + 3) if without else range(0)
        self.stops = []  # (slot of a stop, first slot at which the program is back, its block)
        for restart_ in record["restarts"]:
            stop = int(restart_["at"] / self.slot_s)
            back = next((h for h in self.mine
                         if self.blocks[h]["slot"] > stop and self.prompt(h)), None)
            end = self.blocks[back]["slot"] if back else stop + int(REJOIN_LIMIT / self.slot_s)
            self.stops.append((stop, end, back))

    def latency(self, pool, h):
        """Seconds from the start of the block's slot to its adoption at `pool`, or None."""
        at = self.record["adopted"].get(pool, {}).get(h)
        return None if at is None else at - self.blocks[h]["slot"] * self.slot_s

    def prompt(self, h):
        return all((late := self.latency(pool, h)) is not None and late <= ADOPT_LIMIT
                   for pool in STOCKS)

    def down(self, slot):
        return any(stop <= slot < end for stop, end, _ in self.stops)

    def checked(self, slot):
        return slot // self.epoch in CHECKED


def verdict(failures, **metrics):
    return {"result": "fail" if failures else "pass",
            **({"failures": failures[:8]} if failures else {}), **metrics}


def leadership_schedule(record, facts):
    failures, epochs, scheduled = [], {}, set()
    for epoch in CHECKED:
        if str(epoch) not in record["schedules"]:
            failures.append(f"no schedule of epoch {epoch}")
            continue
        schedule = record["schedules"][str(epoch)]["subject"]
        scheduled.update(schedule)
        counts = dict.fromkeys(("scheduled", "made", "lost_slot_battle", "lost_height_battle",
                                "missed", "while_restarting", "while_without_key"), 0)
        counts["scheduled"] = len(schedule)
        for slot in schedule:
            if facts.held.get(slot, set()) & facts.on_chain:
                kind = "made"
            elif facts.down(slot):
                kind = "while_restarting"
            elif slot in facts.off:
                kind = "while_without_key"
            elif slot in facts.held or slot in facts.forged:
                kind = "lost_slot_battle" if slot in facts.at_slot else "lost_height_battle"
            else:
                kind = "missed"
            counts[kind] += 1
        epochs[str(epoch)] = counts
        if not counts["made"]:
            failures.append(f"epoch {epoch}: no block of the program on the chain")
        if counts["missed"]:
            failures.append(f"epoch {epoch}: {counts['missed']} missed slots")
    outside = sorted(slot for slot in facts.held.keys() | facts.forged.keys()
                     if facts.checked(slot) and slot not in scheduled)
    if outside:
        failures.append(f"blocks of the program outside its schedule, slots {outside[:5]}")
    for pool in STOCKS:  # the schedules must explain the stock blocks too
        leads = {slot for schedules in record["schedules"].values() for slot in schedules[pool]}
        stray = sorted(b["slot"] for b in facts.blocks.values()
                       if b["issuer"] == record["pools"][pool] and facts.checked(b["slot"])
                       and b["slot"] not in leads)
        if stray:
            failures.append(f"blocks of {pool} outside its schedule, slots {stray[:5]}")
    unchecked = sum(len(blocks) for slot, blocks in facts.held.items() if not facts.checked(slot))
    return verdict(failures, epochs=epochs, outside_schedule=len(outside),
                   blocks_of_unchecked_epochs=unchecked)


def adoption_and_state(record, facts):
    failures = [] if facts.mine else ["no block of the program on the chain"]
    for pool in STOCKS:
        if lacking := [h for h in facts.mine if h not in record["adopted"].get(pool, {})]:
            failures.append(f"{pool} did not adopt {len(lacking)} blocks of the program")
    names = {ident: pool for pool, ident in record["pools"].items()}
    mine = set(facts.mine)
    on_top = Counter(names.get(facts.blocks[h]["issuer"], "other") for h in facts.chain
                     if facts.blocks[h]["issuer"] != facts.pool
                     and facts.blocks[h]["previous"] in mine)
    if not on_top:
        failures.append("no stock block on top of a block of the program")
    versions = {tuple(facts.blocks[h]["version"]) for h in facts.mine}
    stock = {tuple(facts.blocks[h]["version"]) for h in facts.chain
             if facts.blocks[h]["issuer"] != facts.pool}
    if facts.mine and versions != stock:
        failures.append(f"the program's headers have protocol version {sorted(versions)}, the "
                        f"stock ones {sorted(stock)}")
    if not (state := record.get("state")):
        failures.append("the three nodes had no common tip")
    else:
        point = state["point"]
        views = {pool: tuple(chain[:chain.index(point) + 1]) if point in chain else ()
                 for pool, chain in record["chains"].items()}
        if len(views) != len(POOLS) or len(set(views.values())) != 1 or not views["stock1"]:
            failures.append("the three nodes do not hold one chain up to the common point")
        for key in ("ledger", "chain_dep"):
            if len(state[key]) != len(POOLS) or len(set(state[key].values())) != 1:
                failures.append(f"the {key} state differs at the point: "
                                f"{state['error'] or state[key]}")
        counted = defaultdict(Counter)  # epoch: blocks of each pool up to the point
        for h in views["stock1"]:
            counted[facts.blocks[h]["slot"] // facts.epoch][facts.blocks[h]["issuer"]] += 1
        for pool, made in state["blocks_made"].items():
            epoch = made["epoch"]
            if (made["current"], made["previous"]) != (dict(counted[epoch]),
                                                       dict(counted[epoch - 1])):
                failures.append(f"{pool}: the ledger's blocks per pool differ from its chain")
    total = Counter(names.get(facts.blocks[h]["issuer"], "other") for h in facts.chain)
    return verdict(failures, blocks_by_pool=dict(total), stock_blocks_on_top=dict(on_top))


def payment(record, facts):
    if not (entry := record["payments"].get("subject")):
        return verdict(["no payment was submitted"])
    failures = []
    metrics = {key: entry[key] for key in ("slot_submitted", "slot_planned")}
    metrics["tx_segments_held"] = record["tx_segments_held"]
    if not record["tx_segments_held"]:
        failures.append("the links held no TxSubmission: they did not isolate the program")
    if entry["error"]:
        failures.append(f"the program refused the payment: {entry['error']}")
    elif not (block := entry["block"]):
        failures.append("the payment did not reach a block")
    else:
        metrics["slot_included"] = facts.blocks[block]["slot"]
        if facts.blocks[block]["issuer"] != facts.pool:
            failures.append("the payment is in a block of another pool")
        if block not in facts.on_chain or not entry["on_stock_nodes"]:
            failures.append("a stock node does not hold the payment")
    return verdict(failures, **metrics)


def adoption_time(record, facts):
    failures, spreads = [], {}
    samples = [h for h in facts.mine if facts.checked(slot := facts.blocks[h]["slot"])
               and not facts.down(slot)]
    for pool in STOCKS:
        times = [(1000 * late, facts.blocks[h]["slot"]) for h in samples
                 if (late := facts.latency(pool, h)) is not None]
        spreads[pool] = cluster.spread(times)
        if not times or len(times) != len(samples):
            failures.append(f"{pool}: {len(samples) - len(times)} of {len(samples)} blocks of the "
                            "program have no adoption time")
        elif spreads[pool]["max"] > 1000 * ADOPT_LIMIT:
            failures.append(f"{pool} adopted a block {spreads[pool]['max']} ms after its slot "
                            f"began (slot {spreads[pool]['max_slot']})")
    return verdict(failures, limit_ms=round(1000 * ADOPT_LIMIT), slot_to_adoption_ms=spreads)


def restart(record, facts):
    failures, stops = [], []
    if (kinds := [r["kind"] for r in record["restarts"]]) != ["forced", "orderly"]:
        failures.append(f"the stops were {kinds}, not one forced and one orderly")
    for entry, (slot, _, back) in zip(record["restarts"], facts.stops):
        kind, status = entry["kind"], entry["exit_status"]
        stop = {"kind": kind, "slot": slot, "exit_status": status, "stop_s": entry["stop_s"]}
        if back is None:
            failures.append(f"no block of the program adopted within {REJOIN_LIMIT} s after the "
                            f"{kind} stop")
        else:
            stop["back_after_s"] = round(record["adopted"]["stock1"][back] - entry["at"], 1)
        if status not in ((-signal.SIGKILL,) if kind == "forced" else (0, -signal.SIGINT)):
            failures.append(f"the {kind} stop ended with status {status}")
        stops.append(stop)
    # Two blocks for a slot: two hashes (seen or named by the program), or a slot signed again
    # where a signature has no hash that could show it to be the same block. SIGKILL can cut
    # off the log after the last one of its launch.
    hashes = defaultdict(set)
    for slot, held in facts.held.items():
        hashes[slot] |= held
    for slot, h, _ in record["named"]:
        hashes[slot].add(h)
    cut = {i for i, entry in enumerate(record["restarts"]) if entry["kind"] == "forced"}
    again = sorted(slot for slot, times in facts.forged.items() if times > 1)
    doubles = {slot for slot, found in hashes.items() if len(found) > 1}
    for slot in again:
        forges = Counter(launch for s, launch in record["forged"] if s == slot)
        found = Counter(launch for s, _, launch in record["named"] if s == slot)
        if any(n - found[launch] > (launch in cut) for launch, n in forges.items()):
            doubles.add(slot)
    if doubles:
        failures.append(f"a second block of the program for slots {sorted(doubles)[:5]}")
    return verdict(failures, stops=stops, slots_with_two_blocks=len(doubles),
                   slots_signed_again_with_the_same_block=sorted(set(again) - doubles))


def kes_rotation(record, facts):
    network = record["network"]
    period, evolutions = network["kes_period_slots"], network["max_kes_evolutions"]
    mine = [facts.blocks[h] for h in facts.mine]
    if not mine:
        return verdict(["no block of the program on the chain"])
    first = mine[0]["counter"]
    periods = sorted({b["slot"] // period for b in mine if b["counter"] == first})
    failures, new = [], []
    if len(periods) < 3:
        failures.append(f"one certificate signed in KES periods {periods}: fewer than two changes")
    if any(not b["kes_start"] <= b["slot"] // period < b["kes_start"] + evolutions for b in mine):
        failures.append("a block is outside the KES periods of its certificate")
    if not (rotation := record.get("rotation")):
        failures.append("no new certificate was issued")
    else:
        new = [b for b in mine if b["counter"] == rotation["counter"]]
        if rotation["counter"] <= first:
            failures.append("the new certificate has no higher issue number")
        if not new:
            failures.append("no adopted block with the new certificate")
        if any(b["kes_start"] != rotation["kes_period"] for b in new):
            failures.append("a block has another KES period than the new certificate")
        # A later certificate, as that of the reload, has a higher number.
        if any(b["counter"] < rotation["counter"]
               and b["slot"] > int(rotation["at"] / facts.slot_s) for b in mine):
            failures.append("a block with the old certificate after the change")
        latest = (record.get("reload") or rotation)["counter"]
        counters = (record.get("state") or {}).get("counters", {})
        if list(counters.values()) != [latest] * len(POOLS):
            failures.append(f"the ledger's certificate issue number of the pool: {counters}")
    return verdict(failures, periods_of_the_first_certificate=periods,
                   blocks_with_the_new_certificate=len(new))


def battles(record, facts):
    """(slot, rival blocks, winner of each node) of each slot that the program and a stock pool
    both lead and for which blocks of two pools exist."""
    rivals = defaultdict(list)
    for h, block in facts.blocks.items():
        rivals[block["slot"]].append(h)
    chosen = {pool: {facts.blocks[h]["slot"]: h for h in chain}
              for pool, chain in record["chains"].items()}
    for schedules in record["schedules"].values():
        for slot in schedules["subject"]:
            if ((slot in schedules["stock1"] or slot in schedules["stock2"])
                    and len({facts.blocks[h]["issuer"] for h in rivals.get(slot, ())}) > 1):
                yield slot, rivals[slot], {pool: chosen.get(pool, {}).get(slot) for pool in POOLS}


def vrf_ties(record, facts):
    """(slot, rivals, winner, block of the lower VRF output) of each battle on one parent that
    the next block of the chain settles for the VRF rule: its maker had heard of all rivals,
    because it made the lower one or came TIE_SETTLE slots later. A block built on the higher
    one before its maker heard of the lower one rightly wins as the longer chain."""
    following = {facts.blocks[h]["previous"]: h for h in facts.chain}
    for slot, rivals, winners in battles(record, facts):
        winner = winners["stock1"]
        if (set(winners.values()) != {winner} or winner not in rivals
                or len({(facts.blocks[h]["previous"], facts.blocks[h]["block"])
                        for h in rivals}) != 1
                or facts.down(slot) or facts.down(slot + 1)):  # a stop: a rival can be missed
            continue
        lower = min(rivals, key=lambda h: facts.blocks[h]["vrf"])
        if (after := following.get(winner)) and (
                facts.blocks[after]["issuer"] == facts.blocks[lower]["issuer"]
                or facts.blocks[after]["slot"] >= slot + TIE_SETTLE):
            yield slot, rivals, winner, lower


def slot_battle(record, facts):
    names = {ident: pool for pool, ident in record["pools"].items()}
    contested = sum(slot in s["stock1"] or slot in s["stock2"]
                    for s in record["schedules"].values() for slot in s["subject"])
    failures, listed, won = [], [], Counter()
    for slot, rivals, winners in battles(record, facts):
        pools = {h: names.get(facts.blocks[h]["issuer"], "other") for h in rivals}
        shown = {pool: pools.get(h, "neither") for pool, h in winners.items()}
        listed.append(f"{slot} {'/'.join(sorted(pools.values()))}: "
                      + " ".join(f"{pool}={shown[pool]}" for pool in POOLS))
        won[shown["stock1"]] += 1
        if len(set(winners.values())) != 1:
            failures.append(f"slot {slot}: the nodes hold different winners")
    judged = list(vrf_ties(record, facts))
    failures += [f"slot {slot}: the winner has not the lower VRF output"
                 for slot, _, winner, lower in judged if winner != lower]
    if not listed:
        failures.append("no slot battle: no slot has blocks of two pools")
    return verdict(failures, contested_slots=contested, battles=len(listed),
                   judged_by_vrf=len(judged), won_by=dict(won), winners=listed)


def stake_change(record, facts):
    stake = {epoch: record["stake"].get(str(epoch)) for epoch in CHECKED}
    if not all(stake.values()):
        return verdict(["no stake of each checked epoch"])
    share = {epoch: s["subject"] / sum(s.values()) for epoch, s in stake.items()}
    scheduled = {epoch: len(record["schedules"][str(epoch)]["subject"]) for epoch in CHECKED}
    failures = []
    if share[3] - max(share[1], share[2]) < 0.2:
        failures.append("the stake change did not raise the program's share in epoch 3")
    if scheduled[3] <= max(scheduled[1], scheduled[2]):
        failures.append("the program's schedule of epoch 3 has no more slots than before")
    entry = record["payments"].get("stake")
    if not (entry and entry["block"] and facts.blocks[entry["block"]]["slot"] // facts.epoch == 1):
        failures.append("the stake change is not in a block of epoch 1")
    epochs = sorted({facts.blocks[h]["slot"] // facts.epoch for h in facts.chain})
    if not {1, 2, 3, 4} <= set(epochs):
        failures.append(f"the chain has blocks only in epochs {epochs}")
    return verdict(failures, share_of_set_stake={e: round(v, 3) for e, v in share.items()},
                   scheduled=scheduled)


def reload(record, facts):
    if not (entry := record.get("reload")):
        return verdict(["no SIGHUP with a key file gone was run"])
    window = range(entry["disabled"] + 1, entry["enabled"])
    scheduled = [slot for schedules in record["schedules"].values() for slot in schedules["subject"]
                 if slot in window]
    failures = [] if scheduled else ["no slot of the program in the time without its key"]
    if forged := sorted(slot for slot in facts.held.keys() | facts.forged.keys() if slot in window):
        failures.append(f"blocks of the program while a key file was gone, slots {forged[:5]}")
    new = [h for h in facts.mine if facts.blocks[h]["counter"] == entry["counter"]]
    back = None
    if not new:
        failures.append("no adopted block with the certificate of the second SIGHUP")
    else:
        back = round(record["adopted"]["stock1"][new[0]] - entry["enabled"] * facts.slot_s, 1)
        if back > REJOIN_LIMIT:
            failures.append(f"the program forged again {back} s after the second SIGHUP")
    return verdict(failures, slot_without_key=entry["disabled"], slot_of_the_new_key=entry["enabled"],
                   scheduled_without_key=len(scheduled), back_after_s=back)


CHECKS = (leadership_schedule, adoption_and_state, payment, adoption_time, restart, kes_rotation,
          slot_battle, stake_change, reload)


def judge(record):
    """{check: verdict} of a record."""
    if reason := record.get("refused") or record.get("harness_error"):  # nothing to judge
        return {check.__name__: {"result": "unavailable", "reason": reason} for check in CHECKS}
    results, facts = {}, None
    for check in CHECKS:
        try:
            facts = facts or Facts(record)
            results[check.__name__] = check(record, facts)
        except (KeyError, IndexError, TypeError, ValueError, ZeroDivisionError) as error:
            results[check.__name__] = verdict([f"no evidence: {type(error).__name__}: {error}"])
    return results


# Faults injected into a record: each must turn its check to "fail".


def forge(record, slot, like):
    """A copy of block `like` at `slot` under a new hash."""
    h = blake2b(f"fault {slot} {like}".encode(), digest_size=32).hexdigest()
    record["blocks"][h] = {**record["blocks"][like], "slot": slot, "hash": h}
    return h


def outside_schedule(record, facts):
    lead = set(record["schedules"]["2"]["subject"])
    slot = next(s for s in range(2 * facts.epoch, 3 * facts.epoch)
                if s not in lead and s not in facts.at_slot)
    forge(record, slot, facts.mine[0])


def checked_block(record, facts):
    """A block of the program on the chain in a checked epoch, outside every restart."""
    return next(h for h in facts.mine if facts.checked(facts.blocks[h]["slot"])
                and not facts.down(facts.blocks[h]["slot"]))


def missed_slot(record, facts):
    slot = facts.blocks[checked_block(record, facts)]["slot"]
    gone = facts.held[slot]
    for chain in record["chains"].values():
        chain[:] = [h for h in chain if h not in gone]
    for h in gone:
        del record["blocks"][h]
    record["forged"] = [entry for entry in record["forged"] if entry[0] != slot]


def second_block(record, facts):
    victim = checked_block(record, facts)
    other = forge(record, facts.blocks[victim]["slot"], victim)
    record["adopted"]["subject"][other] = record["adopted"]["subject"][victim]


def signed_again(record, facts):  # in the last launch, without a block to show it is the same
    victim = facts.blocks[checked_block(record, facts)]["slot"]
    record["forged"].append([victim, len(record["restarts"])])


def late_adoption(record, facts):
    record["adopted"]["stock1"][checked_block(record, facts)] += 5


def split_ledger(record, facts):
    record["state"]["ledger"]["stock2"] = "0" * 64


def payment_by_stock(record, facts):
    record["payments"]["subject"]["block"] = next(h for h in facts.chain
                                                  if facts.blocks[h]["issuer"] != facts.pool)


def old_certificate(record, facts):
    old = record["blocks"][facts.mine[0]]
    for block in record["blocks"].values():
        if block["issuer"] == facts.pool and block["counter"] == record["rotation"]["counter"]:
            block.update(counter=old["counter"], kes_start=old["kes_start"])


def different_winners(record, facts):
    _, rivals, winners = next(battle for battle in battles(record, facts)
                              if battle[2]["stock2"] in battle[1])
    chain = record["chains"]["stock2"]
    chain[chain.index(winners["stock2"])] = next(h for h in rivals if h != winners["stock2"])


def higher_output_wins(record, facts):
    slot, rivals, winner, _ = next(tie for tie in vrf_ties(record, facts) if tie[2] == tie[3])
    loser = next(h for h in rivals if h != winner)
    after = next(h for h in facts.chain if facts.blocks[h]["previous"] == winner)
    for chain in record["chains"].values():
        chain[chain.index(winner)] = loser
    record["blocks"][after]["previous"] = loser


def unchanged_stake(record, facts):
    record["stake"]["3"] = record["stake"]["1"]


def block_without_key(record, facts):
    forge(record, record["reload"]["disabled"] + 1, facts.mine[0])


def no_block_after_reload(record, facts):
    new = {h for h in facts.mine if facts.blocks[h]["counter"] == record["reload"]["counter"]}
    for chain in record["chains"].values():
        chain[:] = [h for h in chain if h not in new]


def other_header_version(record, facts):
    record["blocks"][facts.mine[0]]["version"] = [10, 0]


FAULTS = {
    "block-outside-schedule": ("leadership_schedule", outside_schedule),
    "missed-slot": ("leadership_schedule", missed_slot),
    "second-block-for-a-slot": ("restart", second_block),
    "slot-signed-again": ("restart", signed_again),
    "late-adoption": ("adoption_time", late_adoption),
    "split-ledger": ("adoption_and_state", split_ledger),
    "other-header-version": ("adoption_and_state", other_header_version),
    "payment-in-a-stock-block": ("payment", payment_by_stock),
    "old-certificate-kept": ("kes_rotation", old_certificate),
    "different-winners": ("slot_battle", different_winners),
    "higher-vrf-output-wins": ("slot_battle", higher_output_wins),
    "unchanged-stake": ("stake_change", unchanged_stake),
    "block-without-its-key": ("reload", block_without_key),
    "no-block-after-the-new-key": ("reload", no_block_after_reload),
}


def inject(record, name):
    """A copy of `record` with the fault, or None if the record lacks what it changes."""
    broken = copy.deepcopy(record)
    try:
        FAULTS[name][1](broken, Facts(broken))
    except (KeyError, IndexError, TypeError, ValueError, StopIteration):
        return None
    return broken


def report_of(record, faults=True):
    results = judge(record)
    judged = not (record.get("refused") or record.get("harness_error"))
    caught = {}
    if faults and judged:
        for name, (check, _) in FAULTS.items():
            broken = inject(record, name)
            after = judge(broken)[check] if broken else {"result": "unavailable"}
            caught[name] = {"check": check, "result": after["result"],
                            "caught": results[check]["result"] == "pass"
                            and after["result"] == "fail",
                            **({"failures": after["failures"][:2]} if "failures" in after else {})}
    if record.get("harness_error"):
        result = "harness error"
    elif not judged:
        result = "unavailable"
    elif (all(entry["result"] == "pass" for entry in results.values())
          and all(entry["caught"] for entry in caught.values())):
        result = "pass"
    else:
        result = "fail"
    return {"bench": "producer", "result": result, "adapter": record["adapter"],
            "program_sha256": record.get("program_sha256"), "network": record["network"],
            **{key: record[key] for key in ("host", "crashed", "harness_error") if key in record},
            "checks": results, "faults": caught}


STATUS = {"pass": 0, "fail": 1, "unavailable": 77, "harness error": 125}


def pinned(version):
    """(folder of the pinned cardano-node and cardano-cli, manifest release entry)."""
    root = Path(os.environ.get("MARROW_CACHE") or Path.home() / ".cache/marrow/m0").resolve()
    manifest = json.loads(reference.MANIFEST.read_bytes())
    entry = next(r for r in manifest["releases"] if r["node"] == version)
    pin = entry["linux_x86_64"]
    (root / "reference").mkdir(parents=True, exist_ok=True)
    with open(root / "reference/lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        return reference.unpacked(root, f"cardano-node-{version}", pin["url"], pin["sha256"],
                                  ["./bin/cardano-node", "./bin/cardano-cli"]), entry


def inside(args, run):
    """Runs in the private namespaces."""
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.mount(b"tmpfs", os.fsencode(run), b"tmpfs", 0, b"mode=700,size=2g"):
        raise cluster.Failure(f"cannot mount a tmpfs: {os.strerror(ctypes.get_errno())}")
    libc.prctl(47, 4, 0, 0, 0)  # no ambient capabilities for the nodes and the CLI
    os.umask(0o077)  # the node refuses keys that others can read
    began = time.monotonic()
    cpus, load = len(os.sched_getaffinity(0)), round(os.getloadavg()[0], 1)
    bench = Bench(args, run, *pinned(args.node))
    status = None
    try:
        bench.execute()
    except (cluster.NodeExit, Unmet) as error:
        if isinstance(error, cluster.NodeExit) and error.name != SUBJECT:
            bench.record["harness_error"] = str(error)
            status = 125
            bench.log_tails()
        else:
            bench.failed(str(error))
    except cluster.Stop as stop:
        bench.record["harness_error"] = f"stopped by signal {stop.signum}"
        status = 128 + stop.signum
    except (cluster.Failure, reference.Failure, n2c.Bad, OSError, subprocess.SubprocessError,
            ValueError, KeyError) as error:
        log(traceback.format_exc())
        bench.record["harness_error"] = f"{type(error).__name__}: {error}"
        status = 125
        bench.log_tails()
    finally:
        for signum in cluster.SIGNALS:
            signal.signal(signum, signal.SIG_IGN)
        if bench.observers:
            bench.gather()
        bench.close()
    # The timing checks depend on the host: record how busy it was.
    bench.record["host"] = {"cpus": cpus, "load_average": [load, round(os.getloadavg()[0], 1)]}
    report = report_of(bench.record)
    status = status or STATUS[report["result"]]  # a signal keeps its own status
    report["seconds"] = round(time.monotonic() - began)
    if args.keep and bench.config.is_dir():
        bench.keep(args.keep, report)
    print(json.dumps(report, indent=1), flush=True)
    return status


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--node", default="10.5.3", choices=("10.5.3", "11.2.4"),
                        help="release of the network and the stock nodes (default %(default)s)")
    parser.add_argument("--adapter", default="stock", choices=ADAPTERS)
    parser.add_argument("--producer", type=Path, help="the program under test (stock: default "
                        "the --node release; marrow: a binary or release prefix)")
    parser.add_argument("--signer", type=Path, help="what the marrow adapter gives to --signer, "
                        "or runs on its own with --signer-mode socket")
    parser.add_argument("--signer-mode", default="child", choices=("child", "socket"),
                        help="marrow: the node runs the signer, or connects to its socket "
                        "(default %(default)s)")
    parser.add_argument("--topology", default="p2p", choices=("p2p", "legacy"),
                        help="marrow with --node 10.5.3: the program's topology file is P2P or "
                        "a legacy Producers one (default %(default)s)")
    parser.add_argument("--slot", type=float, default=0.5,
                        help="slot length in seconds (default %(default)s)")
    parser.add_argument("--keep", type=Path, help="copy configurations, genesis, logs, record "
                        "and report to DIR (never keys)")
    parser.add_argument("--judge", type=Path, metavar="RECORD",
                        help="judge a kept record.json again, without a network")
    parser.add_argument("--fault", action="append", choices=FAULTS,
                        help="with --judge: inject this fault first (repeatable)")
    args = parser.parse_args(argv)
    if args.adapter == "marrow" and not (args.producer and args.signer):
        parser.error("--adapter marrow needs --producer and --signer")
    if args.adapter != "marrow" and (args.topology != "p2p" or args.signer_mode != "child"):
        parser.error("--topology legacy and --signer-mode socket are for --adapter marrow")
    if args.topology == "legacy" and args.node.startswith("11."):
        parser.error("node 11 has no legacy topology")
    if args.fault and not args.judge:
        parser.error("--fault needs --judge")
    if not args.slot >= 0.2:
        parser.error("--slot is at least 0.2")
    args.producer = args.producer and args.producer.resolve()
    args.signer = args.signer and args.signer.resolve()
    args.keep = args.keep and args.keep.resolve()
    return args


def main(argv):
    args = parse_args(argv)
    if args.judge:
        record = json.loads(args.judge.read_bytes())
        for name in args.fault or ():
            if (record := inject(record, name)) is None:
                log(f"the record lacks what {name} changes")
                return 125
        report = report_of(record, faults=not args.fault)
        print(json.dumps(report, indent=1), flush=True)
        return STATUS[report["result"]]
    if MOUNT_MARK in os.environ:
        return inside(args, Path(os.environ.pop(MOUNT_MARK)))
    pinned(args.node)  # fetches the inputs once, while there is still a network
    mount = tempfile.mkdtemp(prefix="marrow-producer.")
    try:
        if subprocess.run([*cluster.UNSHARE, "true"]).returncode:
            log("cannot make private user, network, mount and pid namespaces")
            return 125
        return subprocess.run([*cluster.UNSHARE, sys.executable, os.path.abspath(__file__), *argv],
                              env={**os.environ, MOUNT_MARK: mount}).returncode
    finally:
        os.rmdir(mount)


if __name__ == "__main__":
    for signum in cluster.SIGNALS:
        signal.signal(signum, cluster.interrupt)
    try:
        sys.exit(main(sys.argv[1:]))
    except cluster.Stop as stop:
        sys.exit(128 + stop.signum)
