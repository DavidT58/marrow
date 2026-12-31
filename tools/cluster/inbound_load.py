#!/usr/bin/env python3
"""Inbound load on one relay in a private network: one stock producer, the relay under test
and N light node-to-node clients, all driven by one asyncio (epoll) loop in this process.

    inbound_load.py --marrow BUNDLE [--old BUNDLE] CASE...

A CASE is RELAY:CLIENTS[:SOFT/HARD]. RELAY is cardano (10.5.3), run (`marrow run`), serve
(`marrow serve`), old (`marrow run` of --old) or dingo (0.103.3). The clients do a real
handshake, follow the tip with ChainSync and send KeepAlive; a share also fetches each block.
--bulk adds clients that fetch the whole chain nonstop. With SOFT/HARD the relay has that
AcceptedConnectionsLimit, the case records when each client is accepted, closes 5 accepted
ones after 35 s and records the next accepts.

Producer and clients run on --load-cpus, each relay on --relay-cpus. Nothing leaves the
private user and network namespaces. One JSON line per case goes to stdout."""

import argparse
import asyncio
import ctypes
import json
import os
import resource
import shutil
import subprocess
import sys
import tempfile
import time
from hashlib import blake2b
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import cluster  # noqa: E402  the private chain: genesis, node configurations, stock node
import peers  # noqa: E402

PRODUCER, RELAY = 3001, 3000
CHAIN_SYNC, BLOCK_FETCH, KEEP_ALIVE = 2, 3, 8
MOUNT = "MARROW_INBOUND_RUN"
DINGO = "reference/dingo-0.103.3-5ed9f4b9/dingo"


def log(message):
    print(f"inbound: {message}", file=sys.stderr, flush=True)


class Client:
    """One node-to-node initiator. `points` (the observer) records every block it sees."""

    def __init__(self, magic, address, fetch=False, points=None, bulk=None):
        self.magic, self.address, self.fetch = magic, address, fetch
        self.points, self.bulk = points, bulk
        self.headers, self.blocks = [], {}  # (hash, time) of each header, hash: block time
        self.accepted = self.closed = None
        self.retries = 0
        self.wanted, self.busy, self.bytes, self.writer = [], None, 0, None
        self.last, self.left, self.intersected = None, False, None

    def send(self, protocol, message):
        self.writer.write(peers.frame(protocol, message))

    async def run(self, port, start):
        began = time.monotonic()
        try:
            while True:  # as a peer does, dial again while the relay's accept queue drops SYNs
                try:
                    reader, self.writer = await asyncio.wait_for(asyncio.open_connection(
                        "127.0.0.1", port, local_addr=(self.address, 0)), 20)
                    break
                except (OSError, TimeoutError):
                    self.retries += 1
                    await asyncio.sleep(1)
            versions = {v: [self.magic, True, 0, False] for v in (14, 15)}
            self.send(0, [0, versions])
            raw, streams = bytearray(), {}
            while data := await reader.read(1 << 17):
                raw += data
                now = time.monotonic()
                for number, payload in peers.segments(raw):
                    stream = streams.setdefault(number, bytearray())
                    stream += payload
                    while stream:
                        try:
                            message, end = peers.decode(stream)
                        except peers.Truncated:
                            break
                        del stream[:end]
                        self.handle(number, message, now, began, start)
        except OSError:
            pass
        self.closed = time.monotonic()

    def handle(self, number, message, now, began, start):
        self.last = f"{number}:{message[0]}"
        if number == 0:
            if message[0] != 1:
                raise ValueError(f"handshake refused: {message}")
            self.accepted = (now - began, now)
            if self.bulk is not None:
                self.request()
            else:
                self.send(CHAIN_SYNC, [4, start()])
        elif number == CHAIN_SYNC:
            if message[0] in (5, 6):
                self.intersected = message[0] == 5
            if message[0] == 2:
                header = message[1][1][2]
                block = blake2b(header, digest_size=32).digest()
                self.headers.append((block, now))
                slot = peers.decode(header)[0][0][1] if self.fetch or self.points is not None else 0
                if self.points is not None:
                    self.points.append([slot, block])
                if self.fetch:
                    self.wanted.append([slot, block])
                    if self.busy is None:
                        self.request()
            if message[0] in (2, 3, 5):
                self.send(CHAIN_SYNC, [0])
            elif message[0] == 6:
                self.send(CHAIN_SYNC, [4, [[]]])
        elif number == BLOCK_FETCH:
            if message[0] == 4:
                self.bytes += len(message[1][2])
                if self.busy:
                    self.blocks[self.busy[1]] = now
            elif message[0] in (3, 5):
                self.busy = None
                self.request()

    def request(self):
        if self.bulk is not None:
            points = self.bulk
            self.send(BLOCK_FETCH, [0, points[0], points[-1]])
        elif self.wanted:
            self.busy = self.wanted.pop(0)
            self.send(BLOCK_FETCH, [0, self.busy, self.busy])


async def pings(clients):
    while True:
        await asyncio.sleep(10)
        for client in clients:
            if client.writer and client.closed is None:
                client.send(KEEP_ALIVE, [0, 1])


def process(pid):
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1].split()
    status = Path(f"/proc/{pid}/status").read_text()
    kib = {key: int(status.split(f"{key}:")[1].split()[0]) for key in ("VmRSS", "VmHWM")}
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK"), kib


def percentiles(samples):
    if not samples:
        return None
    ordered = sorted(samples)
    return [round(ordered[min(len(ordered) - 1, int(q * len(ordered)))], 1) for q in (0.5, 0.95, 1)]


class Lab:
    def __init__(self, args, run):
        self.args, self.run = args, run
        # Dingo knows a private network only as `devnet`, with magic 42.
        cargs = argparse.Namespace(producers=1, magic=42, k=args.k, f=args.f,
                                   epoch=round(5 * args.k / args.f), conway_epoch=0)
        self.chain = cluster.Cluster(cargs, run, *cluster.pinned_inputs())
        self.cache = Path(os.environ.get("MARROW_CACHE") or Path.home() / ".cache/marrow/m0")
        self.points, self.t0 = [], {}
        self.processes = []

    def spawn(self, name, argv, env, cpus, wrap=()):
        folder = self.run / name
        folder.mkdir(exist_ok=True)
        with open(folder / "node.log", "ab") as out:
            child = subprocess.Popen(["taskset", "-c", cpus, *wrap, *map(str, argv)], cwd=folder,
                                     env=env, stdin=subprocess.DEVNULL, stdout=out, stderr=out)
        self.processes.append(child)
        return child

    def stop(self, child):
        child.terminate()
        try:
            child.wait(30)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()

    def tail(self, name):
        lines = (self.run / name / "node.log").read_text(errors="replace").splitlines()
        log(f"end of {name}/node.log:\n" + "\n".join(lines[-20:]))

    async def start(self):
        c = self.chain
        c.make_genesis()
        keys = self.run / "testnet/pools-keys/pool1"
        config, topology = c.write_node("producer1", [])
        argv = c.run_argv(c.node_bin, "producer1", PRODUCER, config, topology) + [
            "--shelley-kes-key", keys / "kes.skey", "--shelley-vrf-key", keys / "vrf.skey",
            "--shelley-operational-certificate", keys / "opcert.cert"]
        env = {"PATH": os.defpath, "HOME": str(self.run)}
        self.producer = self.spawn("producer1", argv, env, self.args.load_cpus)
        for _ in range(600):
            if c.socket("producer1").exists():
                break
            await asyncio.sleep(0.1)
        await asyncio.sleep(1)
        self.observer = Client(c.args.magic, "127.9.0.1", points=self.points)
        self.observing = asyncio.create_task(self.observer.run(PRODUCER, lambda: [[]]))
        # Without KeepAlive the producer closes the observer after 97 s.
        self.keeping = asyncio.create_task(pings([self.observer]))
        await self.until(lambda: len(self.points) >= 3, 120, "3 blocks of the producer")
        if self.args.txs:
            await asyncio.to_thread(self.transactions, self.args.txs)
            log(f"{len(self.points)} blocks after the transactions")

    def transactions(self, count):
        """`count` payments to ourselves, each with about 12 kB of metadata."""
        c, out = self.chain, self.run / "tx"
        out.mkdir()
        keys = self.run / "testnet/utxo-keys/utxo1"
        net = ["--testnet-magic", c.args.magic]
        sender = c.cli("conway", "address", "build", "--payment-verification-key-file",
                       keys / "utxo.vkey", *net).strip()
        funds = json.loads(c.cli("conway", "query", "utxo", "--address", sender, "--output-json",
                                 "--socket-path", c.socket("producer1"), *net))
        source = max(funds, key=lambda point: funds[point]["value"]["lovelace"])
        value = funds[source]["value"]["lovelace"]
        params = json.loads((self.run / "config/shelley-genesis.json").read_bytes())["protocolParams"]
        size = min(12000, params["maxTxSize"] - 1000)
        fee = params["minFeeA"] * (size + 1000) + params["minFeeB"] + 500_000
        (out / "meta.json").write_text(json.dumps({"1": ["x" * 64] * (size // 68)}))
        for i in range(count):
            value -= fee
            c.cli("conway", "transaction", "build-raw", "--tx-in", source, "--tx-out",
                  f"{sender}+{value}", "--fee", fee, "--metadata-json-file", out / "meta.json",
                  "--out-file", out / "body")
            c.cli("conway", "transaction", "sign", "--tx-body-file", out / "body",
                  "--signing-key-file", keys / "utxo.skey", *net, "--out-file", out / "signed")
            txid = c.cli("conway", "transaction", "txid", "--output-text", "--tx-file",
                         out / "signed").strip()
            txid = json.loads(txid)["txhash"] if txid.startswith("{") else txid
            c.cli("conway", "transaction", "submit", "--tx-file", out / "signed",
                  "--socket-path", c.socket("producer1"), *net)
            source = f"{txid}#0"

    async def until(self, ready, seconds, what, child=None):
        end = time.monotonic() + seconds
        while not ready():
            if child is not None and child.poll() is not None:
                raise cluster.Failure(f"the relay stopped with status {child.returncode}")
            if time.monotonic() > end:
                raise cluster.Failure(f"no {what} in {seconds} s")
            await asyncio.sleep(0.1)

    def prefix(self, kind):
        """A release prefix of the Marrow bundle, whose manifest names the private network."""
        source = Path(self.args.old if kind == "old" else self.args.marrow).resolve()
        prefix = self.run / f"prefix-{kind}"
        if not prefix.exists():
            (prefix / "bin").mkdir(parents=True)
            shutil.copy2(source / "bin/marrow", prefix / "bin/marrow")
            shutil.copytree(source / "lib", prefix / "lib")
            (prefix / "share/marrow").mkdir(parents=True)
        self.chain.marrow_manifest = prefix / "share/marrow/manifest.json"
        self.chain.marrow_manifest.write_text(json.dumps(self.chain.manifest()) + "\n")
        env = {"PATH": os.defpath, "HOME": str(self.run), "LD_LIBRARY_PATH": str(prefix / "lib")}
        return prefix / "bin/marrow", env

    def relay(self, kind, clients, limits, metrics=None, extra=(), wrap=()):
        c = self.chain
        keep = self.run / "relay" / "db"
        if keep.exists() and "--validate-db" in extra:
            keep.rename(self.run / "kept")
        shutil.rmtree(self.run / "relay", ignore_errors=True)
        config, topology = c.write_node("relay", [PRODUCER])
        if "--validate-db" in extra:
            (self.run / "kept").rename(self.run / "relay" / "db")
        if limits:
            text = json.loads(config.read_bytes())
            soft, hard = limits
            text["AcceptedConnectionsLimit"] = {"hardLimit": hard, "softLimit": soft, "delay": 5}
            config.write_text(json.dumps(text) + "\n")
        if metrics:
            text = json.loads(config.read_bytes())
            text["TraceOptions"][""]["backends"].append(f"PrometheusSimple suffix 127.0.0.1 {metrics}")
            config.write_text(json.dumps(text) + "\n")
        env = {"PATH": os.defpath, "HOME": str(self.run / "relay")}
        if kind == "cardano":
            argv = c.run_argv(c.node_bin, "relay", RELAY, config, topology)
        elif kind in ("run", "old"):
            binary, env = self.prefix(kind)
            argv = c.run_argv(binary, "relay", RELAY, config, topology)
        else:
            if kind == "serve":
                binary, env = self.prefix(kind)
                argv = [binary, "serve"]
            else:
                (self.run / "relay/dingo.yaml").write_text(cluster.reference.DINGO_CONFIG)
                argv = [self.cache / DINGO, "serve", "--config", self.run / "relay/dingo.yaml",
                        "--network", "devnet"]
            argv += ["--cardano-config", config, "--topology", topology, "--data-dir",
                     self.run / "relay/db", "--bind-addr", "127.0.0.1", "--port", RELAY,
                     "--socket-path", c.socket("relay"), "--metrics-port", "0",
                     "--health-port", "0", "--peer-sharing=false"]
            # The default of 100 inbound connections would close the others.
            env = {**env, "DINGO_MAX_INBOUND_CONNS": str(max(100, clients + 20)),
                   "DINGO_INBOUND_WARM_TARGET": str(clients + 20)}
            if kind == "dingo":  # its peer list closes inbound peers above 2 x this, at least 200
                env["DINGO_TARGET_KNOWN_PEERS"] = str(clients + 100)
        return self.spawn("relay", [*argv, *extra], env, self.args.relay_cpus, wrap)

    async def synced(self, child):
        """Wait until the relay serves the newest block of the producer."""
        end = time.monotonic() + 180
        while True:
            if child.poll() is not None or time.monotonic() > end:
                raise cluster.Failure("the relay did not serve the producer's tip")
            point = self.points[-1]
            probe = Client(self.chain.args.magic, "127.9.0.2", points=[])
            task = asyncio.create_task(probe.run(RELAY, lambda: [point]))
            for _ in range(60):
                if probe.intersected is not None or task.done():
                    break
                await asyncio.sleep(0.05)
            task.cancel()
            if probe.writer:
                probe.writer.close()
            if probe.intersected:
                return
            await asyncio.sleep(0.5)

    async def case(self, spec):
        kind, count, *rest = spec.split(":")
        count = int(count)
        limits = tuple(map(int, rest[0].split("/"))) if rest else None
        args = self.args
        child = self.relay(kind, count + args.bulk, limits)
        result = {"relay": kind, "clients": count}
        try:
            await self.synced(child)
            await asyncio.sleep(3)
            magic = self.chain.args.magic
            every = max(1, round(1 / args.fetch_share)) if args.fetch_share else 0
            clients = [Client(magic, f"127.1.{i // 250}.{i % 250 + 1}",
                              fetch=bool(every) and i % every == 0) for i in range(count)]
            bulk = [Client(magic, f"127.2.0.{i + 1}", bulk=[self.points[0], self.points[-1]])
                    for i in range(args.bulk)]
            everyone = clients + bulk
            began = time.monotonic()
            tasks = []
            for client in everyone:
                tasks.append(asyncio.create_task(client.run(RELAY, lambda: [self.points[-1]])))
                await asyncio.sleep(args.stagger)
            keep = asyncio.create_task(pings(everyone))
            if limits:
                await self.pace(clients, began, limits, result, child)
            else:
                await self.measure(clients, bulk, began, result, child)
            gone = [c for c in everyone if c.closed is not None and not c.left]
            result["lost"] = len(gone)
            if gone:
                last = {}
                for c in gone:
                    key = f"{'bulk' if c.bulk else 'client'} after {c.last}"
                    last[key] = last.get(key, 0) + 1
                log(f"lost: {last}")
                lines = (self.run / "relay/node.log").read_text(errors="replace").splitlines()
                addresses = {c.address for c in gone}
                named = [line for line in lines if any(f"{a}:" in line for a in list(addresses)[:3])]
                for line in named[:8] or [line for line in lines if "ERROR" in line or "WARN" in line][-8:]:
                    log(line[:500])
            keep.cancel()
            for client in everyone:
                if client.writer:
                    client.writer.close()
            await asyncio.wait(tasks, timeout=10)
            for task in tasks:
                task.cancel()
        except cluster.Failure as error:
            result["error"] = str(error)
            self.tail("relay")
        finally:
            self.stop(child)
        print(json.dumps(result), flush=True)

    async def measure(self, clients, bulk, began, result, child):
        everyone = clients + bulk
        end = time.monotonic() + self.args.accept_timeout
        while time.monotonic() < end and any(c.accepted is None and c.closed is None for c in everyone):
            await asyncio.sleep(0.2)
        accepted = [c for c in everyone if c.accepted is not None]
        result["accepted"] = len(accepted)
        result["dialled_again"] = sum(c.retries for c in everyone)
        result["accept_s"] = round(max((c.accepted[1] for c in accepted), default=began) - began, 1)
        await asyncio.sleep(5)
        start, (cpu, _) = time.monotonic(), process(child.pid)
        bytes_before = sum(c.bytes for c in bulk)
        await asyncio.sleep(self.args.seconds)
        stop, (cpu_end, kib) = time.monotonic(), process(child.pid)
        t0 = {block: at for block, at in self.observer.headers if start <= at <= stop - 2}
        delays = [1000 * (at - t0[block]) for c in clients for block, at in c.headers if block in t0]
        fetched = [1000 * (at - t0[block]) for c in clients for block, at in c.blocks.items() if block in t0]
        missing = sum(1 for c in clients if c.closed is None
                      for block in t0 if all(block != h for h, _ in c.headers))
        result.update(blocks=len(t0), delay_ms=percentiles(delays), fetch_ms=percentiles(fetched),
                      missing=missing, cpu_s=round(cpu_end - cpu, 2), rss_mb=kib["VmRSS"] // 1024,
                      peak_mb=kib["VmHWM"] // 1024)
        if bulk:
            result["bulk_mb_s"] = round((sum(c.bytes for c in bulk) - bytes_before) / (stop - start) / 1e6, 2)

    async def pace(self, clients, began, limits, result, child):
        await asyncio.sleep(35)
        accepted = sorted((c for c in clients if c.accepted), key=lambda c: c.accepted[1])
        result["accept_times"] = [round(c.accepted[1] - began, 2) for c in accepted]
        closed_early = sum(1 for c in clients if c.closed is not None)
        for client in accepted[:5]:
            client.left = True
            client.writer.close()
        left_at = time.monotonic()
        await asyncio.sleep(25)
        later = sorted(c.accepted[1] for c in clients if c.accepted and c.accepted[1] > left_at)
        result.update(accepted=len(accepted), closed_by_relay=closed_early,
                      after_5_left=[round(at - left_at, 2) for at in later])


async def lab(args, run):
    bench = Lab(args, run)
    try:
        await bench.start()
        for spec in args.case:
            log(f"case {spec}")
            await bench.case(spec)
    finally:
        for child in bench.processes:
            if child.poll() is None:
                bench.stop(child)


def inside(args, run, body):
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.mount(b"tmpfs", os.fsencode(run), b"tmpfs", 0, b"mode=700,size=4g"):
        raise cluster.Failure(f"cannot mount a tmpfs: {os.strerror(ctypes.get_errno())}")
    libc.prctl(47, 4, 0, 0, 0)  # the nodes get no capabilities
    os.umask(0o077)
    os.sched_setaffinity(0, parse_cpus(args.load_cpus))
    hard = resource.getrlimit(resource.RLIMIT_NOFILE)[1]  # this process holds every client
    resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))
    asyncio.run(body(args, run))
    return 0


def parse_cpus(text):
    return {int(n) for n in text.split(",")}


def main(argv, body=lab, script=__file__):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("case", nargs="+")
    parser.add_argument("--marrow", required=True, help="Marrow release bundle")
    parser.add_argument("--old", help="control bundle for `old` cases")
    parser.add_argument("--seconds", type=float, default=60, help="measurement window")
    parser.add_argument("--fetch-share", type=float, default=0.2)
    parser.add_argument("--bulk", type=int, default=0)
    parser.add_argument("--txs", type=int, default=0, help="transactions of 12 kB before the cases")
    parser.add_argument("--stagger", type=float, default=0.005, help="seconds between connects")
    parser.add_argument("--accept-timeout", type=float, default=420)
    parser.add_argument("--relay-cpus", default="0,1,8,9")
    parser.add_argument("--load-cpus", default="4,5,12,13")
    parser.add_argument("--k", type=int, default=100)
    parser.add_argument("--f", type=float, default=0.5)
    args = parser.parse_args(argv)
    if MOUNT in os.environ:
        return inside(args, Path(os.environ.pop(MOUNT)), body)
    cluster.pinned_inputs()
    mount = tempfile.mkdtemp(prefix="marrow-inbound.")
    try:
        return subprocess.run([*cluster.UNSHARE, sys.executable, os.path.abspath(script), *argv],
                              env={**os.environ, MOUNT: mount}).returncode
    finally:
        os.rmdir(mount)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
