#!/usr/bin/env python3
"""Block delay while peers and clients send transactions whose scripts take the full budget.

    pending_load.py --marrow PATH [--relay marrow|stock] [--mode run|serve] [--seconds S]
                    [--peers 20] [--clients 5] [--empty-blocks] [--keep DIR]
    pending_load.py --marrow PATH --ordinary N

The network of api_load.py: a stock producer, the relay under test and a stock node behind it,
loopback only. 20 peers offer transactions to the relay with TxSubmission2, 5 clients submit with
LocalTxSubmission and, to Marrow, two more with its built-in Ogmios and Blockfrost. Half of each
mint with a script that succeeds and half with one that runs until its budget ends. Both hash to
the G2 curve, in a transaction budget six times mainnet's, so that each takes about 0.19 s, as
the slowest script found takes under mainnet's. A KeepAlive probe measures the longest turn of the
relay. At the end the relay gets SIGINT while they send.

Pass: each client hears the verdict of its transaction, a transaction on the chain is invalid
exactly when its script fails, and the stop takes at most 2 s. The blocks then carry two such
transactions, whose scripts the relay runs as it takes each block, so the delays say what block
validation costs, not admission. --empty-blocks measures admission alone: proxies keep every
transaction of the relay from the producer, the clients send only scripts that fail (a refused one
takes no room), and it also passes only if the block delay producer to relay is at most 20 ms at p95 and the
probe never waits more than 50 ms. With --relay stock the stock node runs in the relay's place,
the control: the harness reports its numbers and gates nothing.

The relay and producer request transactions without the initial one-minute wait. With
--ordinary, one client submits N transactions of each of two ordinary scripts, one at a
time. Measure admission only. Wait for a block to confirm each batch before the next one.
"""

import argparse
import ctypes
import http.client
import json
import os
import signal
import socket
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import api_load  # noqa: E402
from api_load import cluster, forkproof, genesis11, ogmios  # noqa: E402
import peers  # noqa: E402  the mux and CBOR of the observers

CONWAY = 6
FEE, COIN = 7_000_000, 30_000_000
# The budget of one transaction, six times that of mainnet: then the scripts, which hash to the
# G2 curve until they end, take about 0.2 s, as the slowest script found takes on mainnet.
BUDGET = (60_000_000_000, 14_000_000)
SCRIPTS = Path(__file__).with_name("pending_scripts.json")
TX_SUBMISSION, LOCAL_SUBMISSION = 4, 6
# The ports of the proxies of --empty-blocks: relay to producer, producer to relay.
TO_PRODUCER, TO_RELAY = 3101, 3102
# Set before the harness stops the relay: from then on a closed connection is no failure.
CLOSING = threading.Event()


def indefinite(items):
    return b"\x9f" + b"".join(items) + b"\xff"


def wrapped(tx):
    """[era, #6.24(transaction)], as TxSubmission and LocalTxSubmission carry it."""
    return peers.prefix(4, 2) + peers.encode(CONWAY) + peers.prefix(6, 24) + peers.encode(tx)


class Mux:
    """One connection of a test peer or client, after its handshake."""

    def __init__(self, address, versions):
        self.sock = socket.socket(socket.AF_UNIX if isinstance(address, str) else socket.AF_INET)
        self.sock.settimeout(1.0)
        self.sock.connect(address)
        self.raw, self.streams = bytearray(), {}
        self.send(0, peers.encode([0, versions]))
        reply = self.receive(0, threading.Event())
        if reply[0] != 1:
            raise ValueError(f"handshake refused: {reply}")

    def send(self, protocol, payload):
        for at in range(0, len(payload), 60_000):
            part = payload[at:at + 60_000]
            self.sock.sendall(struct.pack(">IHH", 0, protocol, len(part)) + part)

    def receive(self, protocol, stopping):
        while True:
            stream = self.streams.setdefault(protocol, bytearray())
            if stream:
                try:
                    message, end = peers.decode(stream)
                except peers.Truncated:
                    pass
                else:
                    del stream[:end]
                    return message
            if stopping.is_set():
                raise OSError("stopped")
            try:
                data = self.sock.recv(1 << 16)
            except TimeoutError:
                continue
            if not data:
                raise OSError("connection closed")
            self.raw += data
            for number, payload in peers.segments(self.raw):
                self.streams.setdefault(number, bytearray()).extend(payload)


class Peer(threading.Thread):
    """A node-to-node peer that offers its transactions, each once."""

    def __init__(self, port, txs, stopping):
        super().__init__(daemon=True)
        self.port, self.txs, self.stopping, self.sent, self.failure = port, list(txs), stopping, 0, None

    def run(self):
        try:
            mux = Mux(("127.0.0.1", self.port), {14: [api_load.MAGIC, True, 0, False]})
            mux.send(TX_SUBMISSION, peers.encode([6]))
            unacked, queue = {}, list(self.txs)
            while True:
                message = mux.receive(TX_SUBMISSION, self.stopping)
                if message[0] == 0:
                    _, blocking, ack, req = message
                    for txid in list(unacked)[:ack]:
                        del unacked[txid]
                    ids = []
                    while queue and len(ids) < req:
                        tx = queue.pop(0)
                        unacked[tx.txid] = tx
                        ids.append(peers.prefix(4, 2) + peers.encode([CONWAY, tx.txid])
                                   + peers.encode(len(wrapped(tx.raw))))
                    if ids or not blocking:
                        mux.send(TX_SUBMISSION, peers.prefix(4, 2) + peers.encode(1) + indefinite(ids))
                elif message[0] == 2:
                    wanted = [unacked[txid] for _, txid in message[1] if txid in unacked]
                    self.sent += len(wanted)
                    mux.send(TX_SUBMISSION, peers.prefix(4, 2) + peers.encode(3)
                             + indefinite([wrapped(tx.raw) for tx in wanted]))
        except (OSError, ValueError) as error:
            if not (self.stopping.is_set() or CLOSING.is_set()):
                self.failure = str(error)


class Client(threading.Thread):
    """A node-to-client that submits its transactions one at a time."""

    def __init__(self, path, txs, stopping):
        super().__init__(daemon=True)
        self.path, self.txs, self.stopping = path, list(txs), stopping
        self.answers, self.failure = [], None

    def run(self):
        try:
            mux = Mux(self.path, {0x8000 + v: [api_load.MAGIC, False] for v in range(16, 24)})
            for tx in self.txs:
                if self.stopping.is_set():
                    break
                sent = time.monotonic()
                mux.send(LOCAL_SUBMISSION, peers.prefix(4, 2) + peers.encode(0) + wrapped(tx.raw))
                reply = mux.receive(LOCAL_SUBMISSION, self.stopping)
                self.answers.append((tx, reply[0] == 1, time.monotonic() - sent))
        except (OSError, ValueError) as error:
            if not (self.stopping.is_set() or CLOSING.is_set()):
                self.failure = str(error)


class ApiClient(threading.Thread):
    """A client of the built-in Ogmios or Blockfrost that submits its transactions one at a time."""

    def __init__(self, api, txs, stopping):
        super().__init__(daemon=True)
        self.api, self.txs, self.stopping = api, list(txs), stopping
        self.answers, self.failure = [], None

    def submit(self, connection, tx):
        """True when accepted, False when refused, None when the pool is full."""
        if self.api == "ogmios":
            answer = connection.call("submitTransaction", {"transaction": {"cbor": tx.raw.hex()}})
            return "result" in answer
        connection.request("POST", "/api/v0/tx/submit", tx.raw, {"Content-Type": "application/cbor"})
        response = connection.getresponse()
        response.read()
        return None if response.status == 425 else response.status == 200

    def run(self):
        try:
            connection = (ogmios.Session(api_load.PORTS["ogmios"], timeout=60) if self.api == "ogmios"
                          else http.client.HTTPConnection("127.0.0.1", api_load.PORTS["blockfrost"], timeout=60))
            for tx in self.txs:
                if self.stopping.is_set():
                    break
                sent = time.monotonic()
                accepted = self.submit(connection, tx)
                self.answers.append((tx, accepted, time.monotonic() - sent))
        except (OSError, ValueError, ogmios.ClientError, http.client.HTTPException) as error:
            if not (self.stopping.is_set() or CLOSING.is_set()):
                self.failure = f"{self.api}: {error}"


class Probe(threading.Thread):
    """KeepAlive on a connection of its own, one ping after the other: its longest wait is at
    least the longest turn of the relay."""

    def __init__(self, port, stopping):
        super().__init__(daemon=True)
        self.port, self.stopping, self.waits, self.failure = port, stopping, [], None

    def run(self):
        try:
            mux = Mux(("127.0.0.1", self.port), {14: [api_load.MAGIC, True, 0, False]})
            cookie = 0
            while not self.stopping.is_set():
                cookie = (cookie + 1) % 65536
                sent = time.monotonic()
                mux.send(peers.KEEP_ALIVE, peers.encode([0, cookie]))
                mux.receive(peers.KEEP_ALIVE, self.stopping)
                self.waits.append((1000 * (time.monotonic() - sent), sent))
                time.sleep(0.005)
        except (OSError, ValueError) as error:
            if not (self.stopping.is_set() or CLOSING.is_set()):
                self.failure = str(error)


class Tx:
    def __init__(self, kind, raw):
        self.kind, self.raw = kind, raw
        start, end = peers.elements(raw)[0]
        self.txid = peers.blake2b(raw[start:end])


class NoOffers(peers.Link):
    """A proxy that drops what the relay sends on TxSubmission, so that the producer never asks
    it for transactions."""

    def __init__(self, port, target, relay_is_target):
        self.relay_is_target = relay_is_target
        super().__init__(port, target, 0)

    def verdict(self, stream, unit, from_target):
        if stream == TX_SUBMISSION and from_target == self.relay_is_target:
            return peers.HOLD
        return unit


class Genesis:
    """The Alonzo genesis of the testnet with BUDGET for a transaction, twice that for a block."""

    def __init__(self, path):
        self.path = path

    def read_bytes(self):
        genesis = json.loads(self.path.read_bytes())
        steps, memory = BUDGET
        genesis["maxTxExUnits"] = {"steps": steps, "memory": memory}
        genesis["maxBlockExUnits"] = {**genesis["maxBlockExUnits"], "steps": 2 * steps}
        return json.dumps(genesis).encode()


class PendingLoad(api_load.ApiLoad):
    def network(self):
        self.apex["alonzo"] = Genesis(self.run / "testnet/alonzo-genesis.json")
        self.apex["conway"] = self.run / "testnet/conway-genesis.json"
        self.make_genesis()
        marrow = self.options.relay == "marrow"
        if marrow:
            self.prepare_marrow()
        self.plan()
        # The producer also takes a minute to ask for the relay's transactions by default.
        # Until it asks, the relay cannot make room for the next batch.
        for name in ("producer1", "relay"):
            path = self.config / f"{name}.json"
            settings = json.loads(path.read_bytes())
            settings["TxSubmissionInitDelay"] = 0
            if name == "relay" and self.options.empty_blocks:
                settings["MempoolCapacityBytesOverride"] = 100_000_000
            path.write_text(json.dumps(settings, indent=1) + "\n")
        if self.options.empty_blocks:
            self.proxies = [NoOffers(TO_PRODUCER, api_load.PRODUCER, False), NoOffers(TO_RELAY, api_load.RELAY, True)]
            for name, port, through in (("relay", api_load.PRODUCER, TO_PRODUCER), ("producer1", api_load.RELAY, TO_RELAY)):
                topology = self.config / f"{name}-topology.json"
                roots = json.loads(topology.read_bytes())
                for point in roots["localRoots"][0]["accessPoints"]:
                    if point["port"] == port:
                        point["port"] = through
                topology.write_text(json.dumps(roots, indent=1) + "\n")
        if marrow:
            self.write_manifest()
            checked = self.check_config()
            self.require("marrow check-config accepts the generated chain", checked["pass"], checked)
        self.nodes["relay"].start()
        self.listening("relay", api_load.RELAY)
        for name in ("producer1", "downstream"):
            self.nodes[name].start()
        for name in self.nodes:
            self.observers[name] = api_load.clients_flow.Observer23(name, str(self.socket(name)), api_load.MAGIC)
            self.observers[name].start()
        self.warm_up()

    def query(self, *argv):
        return self.cli(*argv, "--testnet-magic", api_load.MAGIC, "--socket-path", self.socket("downstream"))

    def utxo(self, address):
        return json.loads(self.query("conway", "query", "utxo", "--address", address, "--output-json"))

    def fund(self, count):
        """`count` outputs of COIN at the address of the first genesis key."""
        keys = self.run / "testnet/utxo-keys/utxo1"
        net = ["--testnet-magic", api_load.MAGIC]
        address = self.cli("conway", "address", "build", "--payment-verification-key-file",
                           keys / "utxo.vkey", *net).strip()
        self.key, self.address = keys / "utxo.skey", address
        self.params = self.run / "pp.json"
        self.query("conway", "query", "protocol-parameters", "--out-file", self.params)
        found = []
        source = max(self.utxo(address).items(), key=lambda item: item[1]["value"]["lovelace"])
        source, coin = source[0], source[1]["value"]["lovelace"]
        while len(found) < count:
            batch = min(130, count - len(found))
            fee = 1_000_000
            change = coin - batch * COIN - fee
            body, signed = self.run / "split.raw", self.run / "split.signed"
            self.cli("conway", "transaction", "build-raw", "--tx-in", source,
                     *[item for _ in range(batch) for item in ("--tx-out", f"{address}+{COIN}")],
                     "--tx-out", f"{address}+{change}", "--fee", fee, "--out-file", body)
            self.cli("conway", "transaction", "sign", "--tx-body-file", body, "--signing-key-file",
                     self.key, *net, "--out-file", signed)
            self.cli("conway", "transaction", "submit", "--tx-file", signed, *net,
                     "--socket-path", self.socket("producer1"))
            tx = Tx("split", bytes.fromhex(json.loads(signed.read_bytes())["cborHex"]))
            txid = tx.txid.hex()
            self.require("a split of the genesis funds is on the chain",
                         self.wait(lambda: f"{txid}#{batch}" in self.utxo(address), 120), txid)
            found += [f"{txid}#{i}" for i in range(batch)]
            source, coin = f"{txid}#{batch}", change
        return found

    def scripts(self):
        """The script files and policy ids, from the flat programs of pending_scripts.json."""
        made = {}
        for name, flat in json.loads(SCRIPTS.read_text()).items():
            path = self.run / f"{name}.plutus"
            program = bytes.fromhex(flat)
            envelope = peers.encode(peers.encode(program))
            path.write_text(json.dumps({"type": "PlutusScriptV3", "description": "", "cborHex": envelope.hex()}))
            made[name] = (path, self.cli("conway", "transaction", "policyid", "--script-file", path).strip())
        return made

    def mint(self, number, coin, name, units):
        """A transaction that mints with the script `name` and spends `coin`, its collateral too."""
        path, policy = self.made[name]
        net = ["--testnet-magic", api_load.MAGIC]
        body, signed = self.run / f"tx/{number}.raw", self.run / f"tx/{number}.signed"
        self.cli("conway", "transaction", "build-raw", "--tx-in", coin, "--tx-in-collateral", coin,
                 "--mint", f"1 {policy}.41", "--mint-script-file", path, "--mint-redeemer-value", str(number),
                 "--mint-execution-units", f"({units[0]},{units[1]})",
                 "--tx-out", f"{self.address}+{COIN - FEE}+1 {policy}.41", "--fee", FEE,
                 "--protocol-params-file", self.params, "--out-file", body)
        self.cli("conway", "transaction", "sign", "--tx-body-file", body, "--signing-key-file",
                 self.key, *net, "--out-file", signed)
        tx = Tx(name, bytes.fromhex(json.loads(signed.read_bytes())["cborHex"]))
        body.unlink()
        signed.unlink()
        return tx

    def build(self, kinds, units):
        """One transaction for each name in `kinds`, in order."""
        coins = self.fund(len(kinds))
        (self.run / "tx").mkdir(exist_ok=True)
        self.made = self.scripts()
        with ThreadPoolExecutor(8) as pool:
            return list(pool.map(lambda item: self.mint(item[0], item[1][0], item[1][1], units[item[1][1]]),
                                 enumerate(zip(coins, kinds))))

    def on_chain(self):
        """{txid: invalid} of the transactions in the producer's chain."""
        chain = api_load.recorded(self.observers["producer1"])
        found = {}
        for block in chain[0]:
            raw = chain[2].get(block["hash"])
            if raw is None:
                continue
            # [era, [header, transaction bodies, witness sets, auxiliary data, invalid]]
            fields = peers.elements(raw, peers.elements(raw)[1][0])
            bodies = peers.elements(raw, fields[1][0])
            invalid = set(peers.decode(raw, fields[4][0])[0])
            for i, (at, to) in enumerate(bodies):
                found[peers.blake2b(raw[at:to])] = i in invalid
        return found

    def load(self):
        options = self.options
        each = options.per_source
        apis = ["ogmios", "blockfrost"] if options.relay == "marrow" else []
        sources = options.peers + options.clients + len(apis)
        kinds = ["full" if i % 2 == 0 else "endless" for i in range(sources * each)]
        if options.empty_blocks:
            # A refused transaction takes no room in the pool, which no block empties.
            kinds[options.peers * each:] = ["endless"] * ((sources - options.peers) * each)
        txs = self.build(kinds, {"full": BUDGET, "endless": BUDGET})
        offered = [txs[i * each:(i + 1) * each] for i in range(options.peers)]
        submitted = [txs[(options.peers + i) * each:(options.peers + i + 1) * each] for i in range(sources - options.peers)]
        cluster.log(f"{len(txs)} transactions built")
        self.pause(5)
        stopping = threading.Event()
        probe = Probe(api_load.RELAY, stopping)
        senders = [Peer(api_load.RELAY, mine, stopping) for mine in offered]
        senders += [Client(str(self.socket("relay")), mine, stopping) for mine in submitted[:options.clients]]
        senders += [ApiClient(api, mine, stopping) for api, mine in zip(apis, submitted[options.clients:])]
        begin = time.monotonic()
        probe.start()
        for sender in senders:
            sender.start()
        self.pause(options.seconds)
        end = time.monotonic()
        # The stop of the relay while they send.
        relay = self.nodes["relay"].process
        CLOSING.set()
        began = time.monotonic()
        relay.send_signal(signal.SIGINT)
        stopped = relay.wait(60)
        stop_s = time.monotonic() - began
        stopping.set()
        for sender in [probe, *senders]:
            sender.join(10)

        made = api_load.recorded(self.observers["producer1"])[1]
        relayed = api_load.recorded(self.observers["relay"])[1]
        delays = sorted(1000 * (relayed[b] - at) for b, at in made.items() if begin <= at < end - 2 and b in relayed)
        missing = sum(1 for b, at in made.items() if begin <= at < end - 2 and b not in relayed)
        waits = sorted(wait for wait, _ in probe.waits)
        times = sorted(made.values())
        slow = sorted(probe.waits, reverse=True)[:5]
        chain = self.on_chain()
        by_id = {tx.txid: tx for tx in txs}
        included = [(by_id[txid], invalid) for txid, invalid in chain.items() if txid in by_id]
        wrong_chain = sum(1 for tx, invalid in included if invalid != (tx.kind == "endless"))
        answers = [a for c in senders[options.peers:] for a in c.answers]
        wrong_answers = sum(1 for tx, accepted, _ in answers if accepted is not None and accepted != (tx.kind == "full"))
        failures = [s.failure for s in [probe, *senders] if s.failure]

        def quantile(values, q):
            return round(values[min(len(values) - 1, int(len(values) * q))], 1) if values else None

        report = {
            "blocks": len(delays), "missing": missing,
            "delay_ms": {"median": quantile(delays, 0.5), "p95": quantile(delays, 0.95), "max": quantile(delays, 1)},
            "probe_ms": {"pings": len(waits), "p99": quantile(waits, 0.99), "max": quantile(waits, 1)},
            # The longest pings, with the seconds since the producer adopted the last block.
            "slow_pings": [[round(wait, 1), round(sent - max((t for t in times if t <= sent + wait / 1000), default=sent), 3)]
                           for wait, sent in slow],
            "peer_transactions_sent": sum(p.sent for p in senders[:options.peers]),
            "client_answers": {"median_s": quantile(sorted(took for _, _, took in answers), 0.5),
                               "full": sum(1 for tx, _, _ in answers if tx.kind == "full"),
                               "endless": sum(1 for tx, _, _ in answers if tx.kind == "endless"),
                               "wrong": wrong_answers},
            "on_chain": {"full": sum(1 for tx, _ in included if tx.kind == "full"),
                         "endless": sum(1 for tx, _ in included if tx.kind == "endless"), "wrong": wrong_chain},
            "stop_s": round(stop_s, 3), "stop_status": stopped, "failures": failures[:5],
        }
        passed = (delays and not missing and waits and answers and not wrong_answers and stop_s <= 2
                  and not failures)
        if options.empty_blocks:
            passed = passed and report["delay_ms"]["p95"] <= 20 and waits[-1] <= 50 and not included
        else:
            passed = passed and included and not wrong_chain
        report["verdict"] = "pass" if passed or options.relay == "stock" else "fail"
        return report

    def ordinary(self):
        """The time of each submission of ordinary script transactions, one at a time."""
        count = self.options.ordinary
        # The first runs in the relay's loop, the second on a worker.
        units = {"small": (90_000_000, 1_000_000), "ordinary": (1_500_000_000, 6_000_000)}
        kinds = ["small"] * count + ["ordinary"] * count
        txs = self.build(kinds, units)
        report = {}

        def confirmed(batch):
            included = self.on_chain()
            return all(included.get(tx.txid) is False for tx in batch)

        for name in ("small", "ordinary"):
            times, mine = [], [tx for tx in txs if tx.kind == name]
            for at in range(0, len(mine), 20):
                before = len(self.hashes("relay"))
                self.require("a new block", self.wait(lambda: len(self.hashes("relay")) > before, 120))
                stopping = threading.Event()
                batch = mine[at:at + 20]
                client = Client(str(self.socket("relay")), batch, stopping)
                client.start()
                client.join(60)
                stopping.set()
                self.require(f"the relay accepts {name} transactions",
                             all(accepted for _, accepted, _ in client.answers) and len(client.answers) == len(batch),
                             client.failure)
                times += [1000 * took for _, _, took in client.answers]
                self.require(f"the producer confirms the {name} transactions as valid",
                             self.wait(lambda: confirmed(batch), 120))
            times.sort()
            report[name] = {"count": len(times), "median_ms": round(statistics.median(times), 2),
                            "p90_ms": round(times[len(times) * 9 // 10], 2), "max_ms": round(times[-1], 1),
                            # Trim the slowest tenth only for this sum. Keep the maximum above.
                            "bulk_ms": round(sum(times[:len(times) * 9 // 10]), 1)}
        return {"verdict": "pass", **report}


def inside(args, run):
    isolation = forkproof.isolation()
    if isolation["routes"]:
        cluster.log(f"not a private network namespace: {isolation}")
        return 125
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.mount(b"tmpfs", os.fsencode(run), b"tmpfs", 0, b"mode=700,size=2g"):
        raise cluster.Failure(f"cannot mount a tmpfs: {os.strerror(ctypes.get_errno())}")
    libc.prctl(47, 4, 0, 0, 0)  # PR_CAP_AMBIENT_CLEAR_ALL: the nodes get no capabilities
    os.umask(0o077)
    network = argparse.Namespace(
        producers=1, relay=args.relay, marrow=args.marrow, scenario="api-load", k=api_load.K, f=api_load.F,
        epoch=api_load.EPOCH, conway_epoch=0, magic=api_load.MAGIC, delay=0, keep=None, tx=False)
    lab = PendingLoad(args, network, run, *cluster.pinned_inputs(), None)
    status, report = 125, {}
    try:
        lab.network()
        report = lab.ordinary() if args.ordinary else lab.load()
        status = 0 if report["verdict"] == "pass" else 1
    except (forkproof.Stopped, cluster.NodeExit, cluster.Stop, cluster.Failure) as error:
        cluster.log(f"stopped: {error}")
        lab.log_tails()
    finally:
        for signum in cluster.SIGNALS:
            signal.signal(signum, signal.SIG_IGN)
        if args.keep and lab.config.is_dir():
            args.keep.mkdir(parents=True, exist_ok=True)
            for name in lab.nodes:
                log = lab.run / name / "node.log"
                if log.is_file():
                    (args.keep / f"{name}.log").write_bytes(log.read_bytes()[-4_000_000:])
        lab.close()
    print(json.dumps({"relay": args.relay, **report}, indent=1), flush=True)
    return status


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--marrow", dest="binary", type=Path, required=True)
    parser.add_argument("--relay", choices=("marrow", "stock"), default="marrow")
    parser.add_argument("--mode", choices=("run", "serve"), default="run")
    parser.add_argument("--seconds", type=float, default=90)
    parser.add_argument("--peers", type=int, default=20)
    parser.add_argument("--clients", type=int, default=5)
    parser.add_argument("--per-source", type=int, default=30, help="transactions of each peer and client")
    workload = parser.add_mutually_exclusive_group()
    workload.add_argument("--empty-blocks", action="store_true")
    workload.add_argument("--ordinary", type=int)
    parser.add_argument("--keep", type=Path)
    args = parser.parse_args(argv)
    if args.ordinary is not None and args.ordinary < 1:
        parser.error("--ordinary needs a positive transaction count")
    args.marrow = args.binary.resolve()
    args.binary = args.marrow
    args.window, args.rounds, args.reconnecting, args.rate, args.late_ms = 0, 0, 0, 1.0, 1000
    args.keep = args.keep.resolve() if args.keep else None
    cluster.NODE_RELEASE = genesis11.NODE_RELEASE
    if cluster.MOUNT_MARK in os.environ:
        return inside(args, Path(os.environ.pop(cluster.MOUNT_MARK)))
    genesis11.pinned_inputs()
    cluster.pinned_inputs()
    mount = tempfile.mkdtemp(prefix="marrow-pendingload.")
    try:
        return subprocess.run([*cluster.UNSHARE, sys.executable, os.path.abspath(__file__), *argv],
                              env={**os.environ, cluster.MOUNT_MARK: mount}).returncode
    finally:
        os.rmdir(mount)


if __name__ == "__main__":
    for signum in cluster.SIGNALS:
        signal.signal(signum, cluster.interrupt)
    sys.exit(main(sys.argv[1:]))
