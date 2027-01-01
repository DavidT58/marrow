#!/usr/bin/env python3
"""The one "caught up" state of a relay (Genesis State Machine) with bootstrap peers: the first
sync, a restart, a stall of block production and SIGHUP, each against cardano-node 10.1.4 (--node).

    caught_up.py --marrow PATH [--node R] [--groups g,p,c] [--modes stock,run,serve] [--stall S] [--keep DIR]

In private user, network, mount and pid namespaces (loopback only, a tmpfs), a new synthetic
Conway chain: two stock producers with one pool each and a stock upstream relay behind them,
k = 100, f = 0.1, 1 s slots, so that 3 k / f exceeds the stall. The subjects resolve their names
at a DNS server of the namespace. Each name leads through a forwarder to the upstream or to a
producer; the forwarder tells which subject holds each connection and whether ChainSync runs on
it (hot). The subjects are Marrow `run`, Marrow `serve` and the stock node (--modes), in groups:

  g  one bootstrap peer, four public roots, and two local roots: the relay's own producers, one
     not trustable and one trustable
  p  the unedited official Prime mainnet topology; its ledger peers are the relays of the pools
  c  as g without bootstrap peers, which SIGHUP then adds and removes
  h  a chain: a relay as g, and a second one whose only roots lead to the first; (b) counts the
     seconds to the new tip and the connections that each closes after the stall (with --recovery)
  r  a ring: two relays with each other and the silent upstream of crowd.py as local roots, the
     first one with a public root too. (e) The producers stop, SIGHUP adds bootstrap peers, so both
     quiesce with waits for each other, and the producers go on.
     seconds to the new tip and the connections that each closes after the stall (with --recovery)

(d) The first sync of g and p ends in "caught up". (a) They restart at the tip and are read again
after 180 s. (c) SIGHUP changes the bootstrap peers of c (not caught up) and g (caught up).
(b) The producers stop forging for --stall seconds (key files away, SIGHUP) and go on.

"Caught up" of a subject: the marker file of its database, and its fetch mode from the metric
`marrow_bulk_fetch`; the stock 10.1.4 has no such metric, so it is bulk sync with bootstrap
peers configured and no marker. stdout: a JSON report with the hot and open connections of each
subject by kind at each step. Exit status: 0 all checks pass, 1 a check fails, 125 the lab fails.

In (b) the leave and the return of a `serve` subject come from its log, not from the samples, and
its marker must follow the log within 1 s. `serve` keeps the longer wait of Dingo for a hot peer.
When it leaves "caught up", those waits are already past the limit of the node release, so the peers
close at once, only the trusted peers stay, and it can be caught up again in under 1 s (Dingo has
no such state). `serve` must leave at the age of the reference and then have its peers again. Its
time out of "caught up" is at most the stock node's time, or the longest wait that the stock node
draws after AwaitReply (269 s), and 30 s: that draw is random, so one stock run does not bound
another.

The slots for bootstrap and ledger peers move on their own, also in the stock node. So a read
compares the most of each that a side held in the 60 s around it. During a long stop, independent
ChainSync waits also make both nodes reconnect public roots. If both are caught up at the end of
the stop, compare the median and peak public counts over those same seconds, before the producers
resume. The local roots, trusted roots, marker and fetch mode still refer to the checkpoint.
"""

import argparse
import calendar
import ctypes
import fcntl
import json
import os
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "reference"))
import cluster  # noqa: E402
import peers  # noqa: E402
import reference  # noqa: E402
import crowd  # noqa: E402

MOUNT_MARK = "MARROW_CAUGHT_UP_RUN"  # inside the namespaces: the folder for the run's tmpfs
RELEASE = "10.1.4"  # --node; the default is Prime mainnet, the Praos network with bootstrap peers
MAGIC = 4242
K, F = 100, 0.1
EPOCH = round(10 * K / F)
UPSTREAM, PRODUCERS = 3000, (3001, 3002)  # ports of the stock nodes of the chain
SUBJECT_PORT, METRICS_PORT = 3100, 12800  # the first ports of the subjects
SILENT_PORT = 3900
QUIET = 60  # seconds of (e) without a block before SIGHUP, so that waits after AwaitReply run
PRIME = "prime-mainnet"
# Lab names, their addresses and ports, the kind of peer and the node behind them.
PUBLIC = [f"pub{i}.lab" for i in range(1, 5)]
POOL_RELAYS = [["pool1a.lab", "pool1b.lab"], ["pool2a.lab", "pool2b.lab"]]
ENDPOINTS = [("boot.lab", 3001, "boot", UPSTREAM)]
ENDPOINTS += [(name, 3001, "public", UPSTREAM) for name in PUBLIC]
ENDPOINTS += [("producer1.lab", 3001, "local", PRODUCERS[0]),
              ("producer2.lab", 3001, "trusted", PRODUCERS[1])]
ENDPOINTS += [(name, 3001, "ledger", UPSTREAM) for pool in POOL_RELAYS for name in pool]
ENDPOINTS += [("bootstrap.prime.mainnet.apexfusion.org", 5521, "boot", UPSTREAM),
              ("relay-g1.prime.mainnet.apexfusion.org", 5521, "public", UPSTREAM),
              ("relay-g2.prime.mainnet.apexfusion.org", 5521, "public", UPSTREAM)]
ENDPOINTS += [("silent.lab", 3001, "local", SILENT_PORT)]
ADDRESSES = {name: f"127.1.{i // 250}.{i % 250 + 1}" for i, (name, *_) in enumerate(ENDPOINTS)}
KINDS = ("boot", "public", "local", "trusted", "ledger")
# The longest wait that the stock node draws after AwaitReply (ChainSync, release 10): a peer that
# stops to send is dropped only after it.
STOCK_AWAIT = 269
CHAIN_SYNC = 2


def log(message):
    print(f"caught-up {time.strftime('%T')}: {message}", file=sys.stderr, flush=True)


TRANSITION = re.compile(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?Z marrow info: "
                        r"(caught up with the network|the tip is too old: not caught up)")


def serve_events(transitions, samples, start, stopped, forged, last_slot):
    """What (b) reports for a `serve` subject. `transitions` [(unix second, caught up)] come from
    its log. `samples` [(unix second, marker, peers as before, fewer public and ledger peers)]
    come from the samples, once a second. The producers stopped at `stopped` and went on at
    `forged` (unix seconds)."""
    def age(at):  # of the tip, as in the samples: after the stall the chain has a new tip
        return int(at - start) - last_slot if at < forged else round(at - forged)

    events = {}
    left = next((at for at, caught in transitions if at >= stopped and not caught), None)
    again = next((at for at, caught in transitions if left is not None and at > left and caught), None)
    if left is not None:
        events |= {"left caught up at age": age(left), "left caught up at": round(left - start, 1)}
        dropped = next((at for at, _, _, fewer in samples if at >= left and fewer), None)
        if dropped is not None:
            events["dropped peers at age"] = age(dropped)
    if again is not None:
        events |= {"caught up again at age": age(again), "caught up again at": round(again - start, 1)}
        back = next((at for at, _, held, _ in samples if at >= again and held), None)
        if back is not None:
            events["all back at age"] = age(back)
    wrong = []
    for at, marker, _, _ in samples:
        if any(abs(at - changed) < 1 for changed, _ in transitions):
            continue
        said = [caught for changed, caught in transitions if changed < at]
        if marker != (said[-1] if said else samples[0][1]):
            wrong.append(round(at - start))
    events["samples against the log"] = wrong
    return events


class Zone(threading.Thread):
    """The DNS server of the namespace: an A record per lab name, NXDOMAIN for others."""

    def __init__(self):
        super().__init__(daemon=True)
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.bind(("127.0.0.1", 53))
        self.start()

    def run(self):
        while True:
            query, client = self.socket.recvfrom(4096)
            end, parts = 12, []
            while size := query[end]:
                parts.append(query[end + 1:end + 1 + size])
                end += 1 + size
            name = b".".join(parts).decode(errors="replace").lower()
            kind = int.from_bytes(query[end + 1:end + 3])
            address = ADDRESSES.get(name)
            record = b""
            if address and kind == 1:
                record = struct.pack(">HHHIH", 0xC00C, 1, 1, 300, 4) + socket.inet_aton(address)
            header = query[:2] + struct.pack(">5H", 0x8180 if address else 0x8183, 1, bool(record), 0, 0)
            self.socket.sendto(header + query[12:end + 5] + record, client)


def chain_groups(groups):
    """The groups of the subjects: group h is the chain h, h2; group r is the ring r, r2."""
    pairs = {"h": ("h", "h2"), "r": ("r", "r2")}
    return [g for group in groups for g in pairs.get(group, (group,))]


def silent_upstream(height):
    """crowd.py's upstream that answers and never sends a header."""
    crowd.MAGIC = MAGIC
    server = socket.create_server(("127.0.0.1", SILENT_PORT), backlog=64)

    def accept():
        while True:
            connection, (address, _) = server.accept()
            entry = [address, time.time(), None, None]
            threading.Thread(target=crowd.answer, args=(connection, entry, height), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()


def proc_address(address):
    """A socket address as /proc/net/tcp writes it."""
    ip, port = address
    return f"{struct.unpack('<I', socket.inet_aton(ip))[0]:08X}:{port:04X}"


class Connection:
    """One dial of a subject through a forwarder."""

    def __init__(self, subject, name, kind):
        self.subject, self.name, self.kind = subject, name, kind
        self.opened, self.closed, self.closed_by = time.monotonic(), None, None
        self.chain_sync = None  # "hot" from the first ChainSync message, "done" after MsgDone
        self.raw, self.stream = bytearray(), bytearray()

    def read(self, data):
        """Bytes of the subject: follow the ChainSync messages of its initiator."""
        self.raw += data
        while len(self.raw) >= 8 and len(self.raw) >= (size := 8 + int.from_bytes(self.raw[6:8])):
            number, payload = int.from_bytes(self.raw[4:6]), self.raw[8:size]
            del self.raw[:size]
            if number != CHAIN_SYNC:  # the high bit is set for the responder side
                continue
            self.stream += payload
            while self.stream:
                try:
                    message, end = peers.decode(self.stream)
                except peers.Truncated:
                    break
                del self.stream[:end]
                self.chain_sync = "done" if message[0] == 7 else "hot"


class Forwarders:
    def __init__(self, owner):
        self.owner, self.connections, self.lock = owner, [], threading.Lock()
        for name, port, kind, target in ENDPOINTS:
            server = socket.create_server((ADDRESSES[name], port), backlog=64)
            threading.Thread(target=self.accept, args=(server, name, kind, target), daemon=True).start()

    def accept(self, server, name, kind, target):
        while True:
            client, _ = server.accept()
            threading.Thread(target=self.serve, args=(client, name, kind, target), daemon=True).start()

    def serve(self, client, name, kind, target):
        connection = Connection(self.owner(client), name, kind)
        with self.lock:
            self.connections.append(connection)
        try:
            upstream = socket.create_connection(("127.0.0.1", target), timeout=5)
            upstream.settimeout(None)
        except OSError:
            connection.closed, connection.closed_by = time.monotonic(), "peer"
            client.close()
            return
        back = threading.Thread(target=self.pump, args=(upstream, client, connection, None), daemon=True)
        back.start()
        self.pump(client, upstream, connection, connection.read)
        back.join()
        client.close()
        upstream.close()

    def pump(self, source, sink, connection, observe):
        try:
            while data := source.recv(1 << 16):
                if observe:
                    observe(data)
                sink.sendall(data)
        except OSError:
            pass
        if connection.closed is None:
            connection.closed = time.monotonic()
            connection.closed_by = "subject" if observe else "peer"
        peers.hang_up(source, sink)

    def count(self, subject):
        """{kind: (open, hot)} of the connections that `subject` holds now."""
        with self.lock:
            live = [c for c in self.connections if c.subject == subject and c.closed is None]
        return {kind: (len({c.name for c in live if c.kind == kind}),
                       len({c.name for c in live if c.kind == kind and c.chain_sync == "hot"}))
                for kind in KINDS}

    def closed(self, subject, since):
        """The connections that `subject` closed after `since`."""
        with self.lock:
            return sum(c.subject == subject and c.closed_by == "subject" and c.closed >= since
                       for c in self.connections)


class Subject:
    def __init__(self, lab, group, mode, number):
        self.lab, self.group, self.mode = lab, group, mode
        self.name = f"{group}-{mode}"
        self.port, self.metrics_port = SUBJECT_PORT + number, METRICS_PORT + number
        self.folder = lab.run / self.name
        self.folder.mkdir()
        self.config = self.folder / "config.json"
        self.topology = self.folder / "topology.json"
        self.database = self.folder / "db"
        self.socket = self.folder / "node.socket"
        self.log = self.folder / "node.log"
        self.process, self.starts, self.bootstrap = None, 0, False
        # Its chain over node-to-client, for the tip; it reconnects after a restart.
        self.observer = lab.observers[self.name] = peers.Observer(self.name, str(self.socket), MAGIC)
        self.observer.start()

    def argv(self):
        binary = self.lab.node_bin if self.mode == "stock" else self.lab.marrow_bin
        port = ["--port", str(self.port)]
        common = ["--topology", self.topology, "--socket-path", self.socket, *port]
        if self.mode == "serve":
            return [binary, "serve", "--cardano-config", self.config, "--data-dir", self.database,
                    "--bind-addr", "127.0.0.1", "--metrics-port", str(self.metrics_port),
                    "--peer-sharing=false", "--storage-mode", "core", *common]
        argv = [binary, "run", "--config", self.config, "--database-path", self.database,
                "--host-addr", "127.0.0.1", *common]
        return argv + ["+RTS", "-N2", "-RTS"] if self.mode == "stock" else argv

    def start(self):
        env = {"PATH": os.defpath, "HOME": str(self.folder)}
        if self.mode != "stock":
            env = {**self.lab.marrow_env, "HOME": str(self.folder), "BLOOD_THREADS": "2"}
        self.starts += 1
        with open(self.log, "ab") as out:
            self.process = subprocess.Popen(self.argv(), cwd=self.folder, env=env,
                                            stdin=subprocess.DEVNULL, stdout=out,
                                            stderr=subprocess.STDOUT)

    def stop(self):
        if self.process is None or self.process.poll() is not None:
            return
        self.process.send_signal(signal.SIGINT if self.mode == "stock" else signal.SIGTERM)
        try:
            self.process.wait(40)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()

    def write_topology(self, value):
        self.bootstrap = bool(value.get("bootstrapPeers"))
        self.topology.write_text(json.dumps(value, indent=1) + "\n")

    def reload(self, value):
        self.write_topology(value)
        self.process.send_signal(signal.SIGHUP)

    def metrics(self):
        try:
            with self.lab.opener.open(f"http://127.0.0.1:{self.metrics_port}/metrics", timeout=2) as reply:
                text = reply.read().decode(errors="replace")
        except OSError:
            return {}
        out = {}
        for line in text.splitlines():
            parts = line.split()
            if len(parts) == 2 and not line.startswith("#"):
                out[parts[0].split("{")[0]] = parts[1]
        return out

    def marker(self):
        """The marker of the caught-up state: the reference's gsm/CaughtUpMarker, or Marrow's."""
        folder = self.database / "gsm" if self.mode == "stock" else self.database
        return (folder / "CaughtUpMarker").exists()

    def transitions(self):
        """[(unix second, caught up)] for each change of the state that Marrow logged."""
        out = []
        for line in self.log.read_text(errors="replace").splitlines():
            if match := TRANSITION.fullmatch(line):
                second, fraction, message = match.groups()
                at = calendar.timegm(time.strptime(second, "%Y-%m-%dT%H:%M:%S")) + float(f"0{fraction or ''}")
                out.append((at, message == "caught up with the network"))
        return out

    def state(self, tip_slot):
        metrics = self.metrics() if self.mode != "stock" else {}
        chain = self.observer.snapshot()
        slot = chain[-1]["slot"] if chain else None
        marker, at = self.marker(), time.time()
        if self.mode != "stock":
            bulk = metrics.get("marrow_bulk_fetch")
            fetch = None if bulk is None else ("bulk" if float(bulk) else "deadline")
        else:
            old = slot is None or int(time.time() - self.lab.start) - slot >= 1000
            fetch = "bulk" if old or (self.bootstrap and not marker) else "deadline"
        return {"links": self.lab.forwarders.count(self.name), "marker": marker, "fetch": fetch,
                "slot": slot, "at": at}


def shown(state, field=1):
    """`boot/public/local/trusted/ledger` counts: hot (field 1) or open (field 0) connections."""
    return "/".join(str(state["links"][kind][field]) for kind in KINDS)


def inputs():
    """cluster.py's tools and genesis files (its cardano-cli writes a Byron genesis, the 10.1.4
    one does not), and the pinned cardano-node 10.1.4 with its manifest release entry."""
    tools, _, genesis = cluster.pinned_inputs()
    root = Path(os.environ.get("MARROW_CACHE") or Path.home() / ".cache/marrow/m0").resolve()
    manifest = json.loads(reference.MANIFEST.read_bytes())
    entry = next(r for r in manifest["releases"] if r["node"] == RELEASE)
    pin = entry["linux_x86_64"]
    with open(root / "reference/lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        folder = reference.unpacked(root, f"cardano-node-{RELEASE}", pin["url"], pin["sha256"],
                                    ["./bin/cardano-node"])
    return tools, folder / "cardano-node", entry, genesis


class Lab(cluster.Cluster):
    def __init__(self, args, run, tools, node, release, apex):
        options = argparse.Namespace(producers=2, magic=MAGIC, k=K, f=F, epoch=EPOCH, conway_epoch=0,
                                     marrow=args.marrow, scenario="baseline")
        super().__init__(options, run, tools, release, apex)
        self.lab_args, self.node_bin = args, node
        self.marrow_env = {}
        self.subjects, self.forwarders = [], None
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        self.timeline, self.last, self.points = [], {}, {}
        self.upstream_tip = 0
        self.began, self.began_unix = time.monotonic(), time.time()

    def cli(self, *argv):
        if argv[:3] == ("conway", "genesis", "create-testnet-data"):
            relays = self.run / "relays.json"
            relays.write_text(json.dumps({str(i): [{"single host name": {"dnsName": name, "port": 3001}}
                                                   for name in names]
                                          for i, names in enumerate(POOL_RELAYS)}))
            argv += ("--relays", relays)
        return super().cli(*argv)

    def manifest(self):
        out = super().manifest()
        out["profiles"][0]["reference"]["node"] = RELEASE
        return out

    def keys(self, name, suffix):
        return self.run / f"testnet/pools-keys/pool{name[-1]}/{suffix}.skey"

    def setup(self):
        self.prepare_marrow()
        self.make_genesis()
        for i, name in enumerate(self.producers):
            keys = self.run / f"testnet/pools-keys/pool{i + 1}"
            other = PRODUCERS[1 - i]
            self.stock_node(name, PRODUCERS[i], [other, UPSTREAM],
                            ["--shelley-kes-key", keys / "kes.skey", "--shelley-vrf-key", keys / "vrf.skey",
                             "--shelley-operational-certificate", keys / "opcert.cert"])
        self.stock_node("upstream", UPSTREAM, list(PRODUCERS))
        # The manifest's config and topology pins: the profile of the private chain.
        self.write_node("relay", [UPSTREAM])
        self.write_manifest()
        for node in self.nodes.values():
            node.argv += ["+RTS", "-N2", "-RTS"]
            node.start()
        self.listening("upstream", UPSTREAM)
        self.observers["upstream"] = peers.Observer("upstream", ("127.0.0.1", UPSTREAM), MAGIC)
        self.observers["upstream"].start()

    def subject_config(self, subject):
        config = self.node_config(False)
        for key in list(config):
            if key.startswith("TargetNumber") or key.startswith("MaxConcurrency"):
                del config[key]
        for path, _ in self.genesis.values():
            shutil.copyfile(path, subject.folder / path.name)
        backends = ["Stdout MachineFormat"]
        if subject.mode != "stock":  # 10.1.4 has no such backend; it serves Marrow's metrics
            backends.append(f"PrometheusSimple suffix 127.0.0.1 {subject.metrics_port}")
        config["TraceOptions"] = {"": {"severity": "Info", "backends": backends}}
        subject.config.write_text(json.dumps(config, indent=1) + "\n")

    # Topologies

    def generic(self, bootstrap=True):
        def group(names, **fields):
            return {"accessPoints": [{"address": n, "port": 3001} for n in names],
                    "advertise": False, **fields}

        value = {"localRoots": [group(["producer1.lab"], valency=1),
                                group(["producer2.lab"], valency=1, trustable=True)],
                 "publicRoots": [group(PUBLIC)], "useLedgerAfterSlot": -1}
        value["bootstrapPeers"] = [{"address": "boot.lab", "port": 3001}] if bootstrap else None
        return value

    def prime(self):
        root = Path(os.environ.get("MARROW_CACHE") or Path.home() / ".cache/marrow/m0").resolve()
        manifest = json.loads(reference.MANIFEST.read_bytes())
        profile = next(p for p in manifest["profiles"] if p["name"] == PRIME)
        path = root / "profiles" / PRIME / profile["topology"]["path"]
        if reference.sha256(path) != profile["topology"]["sha256"]:
            raise cluster.Failure(f"{path} is not the official Prime mainnet topology")
        return json.loads(path.read_bytes())

    def make_subjects(self):
        """One subject per group and mode; groups h and r are pairs of relays."""
        wanted = [(g, m) for g in chain_groups(self.lab_args.groups) for m in self.lab_args.modes]
        self.subjects = [Subject(self, group, mode, number) for number, (group, mode) in enumerate(wanted)]
        for subject in self.subjects:
            self.subject_config(subject)
            if subject.group == "p":
                value = self.prime()
            elif subject.group == "h2":
                value = self.behind(subject.mode)
            elif subject.group in ("r", "r2"):
                value = self.ring_roots(subject)
            else:
                value = self.generic(subject.group in ("g", "h"))
            subject.write_topology(value)

    def ring_roots(self, subject):
        """The topology of a relay of the ring: the other one and the silent upstream as local
        roots; only the first relay has a public root."""
        other = f"{'r2' if subject.group == 'r' else 'r'}-{subject.mode}"
        name = f"ring-{other}.lab"
        ADDRESSES[name] = f"127.3.0.{len(ADDRESSES) % 250 + 1}"
        ENDPOINTS.append((name, 3001, "local", next(s.port for s in self.subjects if s.name == other)))
        local = [{"accessPoints": [{"address": n, "port": 3001}], "advertise": False, "valency": 1}
                 for n in (name, "silent.lab")]
        public = [{"accessPoints": [{"address": PUBLIC[0], "port": 3001}], "advertise": False}]
        return {"localRoots": local, "publicRoots": public if subject.group == "r" else [],
                "useLedgerAfterSlot": -1, "bootstrapPeers": None}

    def behind(self, mode):
        """The topology of the second relay of the chain: its only roots lead to the first one."""
        port = next(s.port for s in self.subjects if s.name == f"h-{mode}")
        names = {"boot": f"chain-boot-{mode}.lab", "public": f"chain-{mode}.lab"}
        for kind, name in names.items():
            ADDRESSES[name] = f"127.2.0.{len(ADDRESSES) % 250 + 1}"
            ENDPOINTS.append((name, 3001, kind, port))
        first = {"accessPoints": [{"address": names["public"], "port": 3001}], "advertise": False}
        return {"localRoots": [], "publicRoots": [first], "useLedgerAfterSlot": -1,
                "bootstrapPeers": [{"address": names["boot"], "port": 3001}]}

    def group(self, *groups):
        return [s for s in self.subjects if s.group in groups]

    # Observation

    def sample(self):
        chain = self.observers["upstream"].snapshot()
        if chain:
            self.upstream_tip = chain[-1]["slot"]
        states = {s.name: s.state(self.upstream_tip) for s in self.subjects if s.process}
        for name, state in states.items():
            brief = (shown(state), shown(state, 0), state["marker"], state["fetch"])
            if self.last.get(name) != brief:
                self.last[name] = brief
                self.timeline.append([round(time.monotonic() - self.began), name, *brief])
        for subject in self.subjects:
            if subject.process and subject.process.poll() is not None:
                raise cluster.NodeExit(subject.name, subject.process.returncode)
        self.check_alive()
        return states

    def watch(self, seconds, until=None):
        """Sample every second for `seconds`, or until `until(states)` holds; the last states."""
        deadline = time.monotonic() + seconds
        while True:
            states = self.sample()
            if time.monotonic() >= deadline or until and until(states):
                return states
            time.sleep(1)

    def checkpoint(self, label, groups):
        states = self.sample()
        chosen = {s.name: states[s.name] for s in self.group(*groups) if s.name in states}
        at = round(time.monotonic() - self.began)
        self.points[label] = {
            name: {"at": at, "hot": shown(state), "open": shown(state, 0), "caught_up": state["marker"],
                   "fetch": state["fetch"],
                   "behind_slots": None if state["slot"] is None else self.upstream_tip - state["slot"]}
            for name, state in chosen.items()}
        log(f"{label}: " + ", ".join(f"{n} {p['hot']} {p['fetch']}{'*' if p['caught_up'] else ''}"
                                     for n, p in self.points[label].items()))
        self.watch(30)  # the samples of the 30 s after it, for most()

    def most(self, name, at, kind):
        """The most hot peers of `kind` that `name` held in the 60 s around second `at`."""
        held, before = [], "0/0/0/0/0"
        for when, subject, hot, *_ in self.timeline:
            if subject == name and when <= at + 30:
                if when < at - 30:
                    before = hot
                else:
                    held.append(hot)
        return max(int(hot.split("/")[KINDS.index(kind)]) for hot in [before, *held])

    def public_at_stall(self, name, at):
        """Median and peak at one-second intervals. The timeline only stores changes."""
        second, last = at - 30, at + 30
        count, samples = 0, []
        for when, subject, hot, *_ in self.timeline:
            if when > last:
                break
            if subject != name:
                continue
            if when > second:
                samples.extend([count] * (when - second))
                second = when
            count = int(hot.split("/")[KINDS.index("public")])
        samples.extend([count] * (last + 1 - second))
        samples.sort()
        return samples[len(samples) // 2], samples[-1]

    # The steps

    def first_sync(self):
        """(d): every g and p subject reaches the tip and is caught up."""
        began = time.monotonic()
        caught = {}

        def done(states):
            for subject in self.group("g", "p", "h", "h2", "r", "r2"):
                state = states[subject.name]
                at_tip = state["slot"] is not None and self.upstream_tip - state["slot"] <= 60
                if at_tip and state["fetch"] == "deadline" and subject.name not in caught:
                    caught[subject.name] = round(time.monotonic() - began)
            return len(caught) == len(self.group("g", "p", "h", "h2", "r", "r2"))

        self.watch(self.lab_args.first_sync, done)
        self.points["d caught up after s"] = {
            s.name: caught.get(s.name) for s in self.group("g", "p", "h", "h2", "r", "r2")}
        log(f"first sync: {self.points['d caught up after s']}")

    def ring(self):
        """(e): the ring quiesces while no block comes: SIGHUP adds bootstrap peers, then blocks
        come again."""
        watched = self.group("r", "r2")
        self.watch(self.lab_args.settle)
        self.checkpoint("e before", ["r", "r2"])
        self.forging(False)
        last_slot = self.observers["upstream"].snapshot()[-1]["slot"]
        self.watch(QUIET)
        for subject in watched:
            value = json.loads(subject.topology.read_bytes())
            value["bootstrapPeers"] = [{"address": "boot.lab", "port": 3001}]
            subject.reload(value)
        self.watch(10)
        self.checkpoint("e quiescing", ["r", "r2"])
        forged_at = time.monotonic()
        self.forging(True)
        arrived = {}

        def at_tip(states):
            for subject in watched:
                slot = states[subject.name]["slot"]
                if slot is not None and slot > last_slot:
                    arrived.setdefault(subject.name, round(time.monotonic() - forged_at))
            return len(arrived) == len(watched)

        self.watch(self.lab_args.recovery, at_tip)
        self.checkpoint("e after", ["r", "r2"])
        self.points["e seconds to the new tip"] = {s.name: arrived.get(s.name) for s in watched}
        log(f"ring: {self.points['e seconds to the new tip']}")

    def reload_bootstrap(self, groups, bootstrap, label):
        for subject in self.group(*groups):
            value = json.loads(subject.topology.read_bytes())
            value["bootstrapPeers"] = [{"address": "boot.lab", "port": 3001}] if bootstrap else None
            subject.reload(value)
        self.watch(self.lab_args.settle)
        self.checkpoint(label, groups)

    def restart(self):
        """(a): restart at the tip and read again after --settle seconds."""
        self.checkpoint("a before restart", ["g", "p"])
        for subject in self.group("g", "p"):
            subject.stop()
        for subject in self.group("g", "p"):
            subject.start()
        self.watch(self.lab_args.after_restart)
        self.checkpoint("a after restart", ["g", "p"])

    def forging(self, on):
        for name in self.producers:
            for suffix in ("kes", "vrf"):
                key, off = self.keys(name, suffix), self.keys(name, suffix).with_suffix(".off")
                os.rename(off, key) if on else os.rename(key, off)
            self.nodes[name].process.send_signal(signal.SIGHUP)
        log(f"the producers {'forge again' if on else 'stop forging'}")

    def stall(self):
        """(b): no block for --stall seconds, then blocks again."""
        watched = self.group("g", "p", "h", "h2")
        self.watch(self.lab_args.settle)
        self.checkpoint("b before", ["g", "p", "h", "h2"])
        states = self.sample()
        had = {s.name: {kind: states[s.name]["links"][kind][1] for kind in KINDS} for s in watched}
        stopped = time.time()
        self.forging(False)
        stopped_at = int(time.time() - self.start)
        last_slot = self.observers["upstream"].snapshot()[-1]["slot"]
        events = {s.name: {} for s in watched}
        sampled = {s.name: [] for s in watched if s.mode == "serve"}

        def holds(name, state):
            """Whether `name` has at least its hot peers of before, bootstrap peers aside."""
            return all(state["links"][kind][1] >= had[name][kind] for kind in KINDS if kind != "boot")

        def note(states):
            """At which age of the tip a subject leaves and enters "caught up", drops public or
            ledger peers, has its peers again, and loses and regains its producer."""
            age = int(time.time() - self.start) - self.upstream_tip
            for subject in watched:
                state, seen, held = states[subject.name], events[subject.name], had[subject.name]
                counts = state["links"]
                fewer = counts["public"][1] + counts["ledger"][1] < held["public"] + held["ledger"]
                if subject.mode == "serve":  # see serve_events
                    sampled[subject.name].append((state["at"], state["marker"], holds(subject.name, state), fewer))
                else:
                    if not state["marker"]:
                        seen.setdefault("left caught up at age", age)
                        seen.setdefault("left caught up at", round(state["at"] - self.start, 1))
                    elif "left caught up at age" in seen:
                        seen.setdefault("caught up again at age", age)
                        seen.setdefault("caught up again at", round(state["at"] - self.start, 1))
                    if "left caught up at age" in seen and fewer:
                        seen.setdefault("dropped peers at age", age)
                    if "caught up again at age" in seen and holds(subject.name, state):
                        seen.setdefault("all back at age", age)
                if held["local"] and not counts["local"][1]:
                    seen.setdefault("producer lost at age", age)
                elif counts["local"][1] and "producer lost at age" in seen:
                    seen.setdefault("producer back at age", age)
            return False

        self.watch(self.lab_args.stall, note)
        self.checkpoint("b end of stall", ["g", "p", "h", "h2"])
        forged_at, forged = time.monotonic(), time.time()
        self.forging(True)
        resumed, at_tip_after = {}, {}

        def back(states):
            note(states)
            for subject in watched:
                state = states[subject.name]
                at_tip = state["slot"] is not None and state["slot"] > last_slot
                if at_tip:
                    at_tip_after.setdefault(subject.name, round(time.monotonic() - forged_at))
                if at_tip and state["marker"] and holds(subject.name, state):
                    resumed.setdefault(subject.name, round(time.monotonic() - forged_at))
            # The chain of group h counts closes over the whole window.
            return len(resumed) == len(watched) and "h" not in self.lab_args.groups

        self.watch(self.lab_args.recovery, back)
        self.checkpoint("b after resume", ["g", "p", "h", "h2"])
        for subject in watched:
            if subject.mode == "serve":
                events[subject.name] |= serve_events(subject.transitions(), sampled[subject.name],
                                                     self.start, stopped, forged, last_slot)
            events[subject.name]["links as before, seconds after resume"] = resumed.get(subject.name)
            events[subject.name]["seconds to the new tip"] = at_tip_after.get(subject.name)
            events[subject.name]["closes after resume"] = self.forwarders.closed(subject.name, forged_at)
        self.points["b stall"] = events
        log(f"stall from age {stopped_at - last_slot}: {events}")

    def execute(self):
        self.setup()
        self.make_subjects()
        self.forwarders = Forwarders(self.owner)
        if self.group("r"):
            silent_upstream(lambda: len(self.observers["upstream"].snapshot()))
        # Warm up: a chain of some blocks before the subjects start.
        self.wait(lambda: len(self.observers["upstream"].snapshot()) >= self.lab_args.warm_blocks, 600)
        log("subjects start")
        self.began, self.began_unix = time.monotonic(), time.time()
        for subject in self.subjects:
            subject.start()
        if self.group("g", "p", "h", "h2", "r", "r2"):
            self.first_sync()
        if self.group("c"):
            self.watch(self.lab_args.settle)
            self.checkpoint("c without bootstrap", ["c"])
            self.reload_bootstrap(["c"], True, "c bootstrap added")
            self.reload_bootstrap(["c"], False, "c bootstrap removed")
            for subject in self.group("c"):
                subject.stop()
                subject.process = None
        if self.group("g", "p"):
            self.restart()
        if self.group("g"):
            self.reload_bootstrap(["g"], False, "g caught up, bootstrap removed")
            self.reload_bootstrap(["g"], True, "g caught up, bootstrap added")
        if self.group("g", "p", "h", "h2") and self.lab_args.stall:
            self.stall()
        if self.group("r"):
            self.ring()

    def owner(self, client):
        """The subject whose process holds the other end of `client`."""
        ends = proc_address(client.getpeername()), proc_address(client.getsockname())
        for _ in range(20):
            for line in Path("/proc/net/tcp").read_text().splitlines()[1:]:
                fields = line.split()
                if (fields[1], fields[2]) != ends:
                    continue
                want = f"socket:[{fields[9]}]"
                for subject in self.subjects:
                    if not subject.process:
                        continue
                    fds = Path(f"/proc/{subject.process.pid}/fd")
                    try:
                        for fd in fds.iterdir():
                            if os.readlink(fd) == want:
                                return subject.name
                    except OSError:
                        continue
            time.sleep(0.05)
        log(f"no subject owns {ends}")
        return None

    # Judgement

    def checks(self):
        """Each Marrow subject against the stock subject of its group."""
        out = {}

        def pair(group, mode):
            return f"{group}-{mode}", f"{group}-stock"

        def same(label, names):
            point = self.points.get(label, {})
            mine, theirs = names
            if mine in point and theirs in point:
                a, b = point[mine], point[theirs]

                def counts(name, p):  # the slots for bootstrap and ledger peers move on their own
                    read = dict(zip(KINDS, map(int, p["hot"].split("/"))))
                    return read | {kind: self.most(name, p["at"], kind) for kind in ("boot", "ledger")}
                left, right = counts(mine, a), counts(theirs, b)
                if label == "b end of stall" and a["caught_up"] and b["caught_up"]:
                    left["public"] = self.public_at_stall(mine, a["at"])
                    right["public"] = self.public_at_stall(theirs, b["at"])
                equal = (left, a["caught_up"], a["fetch"]) == (right, b["caught_up"], b["fetch"])
                if label == "b end of stall" and mine.endswith("-serve") and a["caught_up"] != b["caught_up"]:
                    # One of the two is back. `serve` that is back has its peers of before; `serve`
                    # that is still out has no public or ledger peer. The times are judged below.
                    hot = dict(zip(KINDS, map(int, a["hot"].split("/"))))
                    held, before = counts(mine, a), counts(mine, self.points["b before"][mine])
                    equal = (all(held[k] >= before[k] for k in KINDS if k != "boot") if a["caught_up"]
                             else hot["public"] == hot["ledger"] == 0)
                out[f"{label}: {mine} as stock"] = equal

        for group in chain_groups(self.lab_args.groups):
            for mode in self.lab_args.modes:
                if mode == "stock":
                    continue
                names = pair(group, mode)
                mine, theirs = names
                for label in ("a before restart", "a after restart", "c without bootstrap", "c bootstrap added",
                              "c bootstrap removed", "g caught up, bootstrap removed",
                              "g caught up, bootstrap added", "b before", "b end of stall", "b after resume"):
                    same(label, names)
                synced = self.points.get("d caught up after s", {})
                if theirs in synced:
                    out[f"d: {mine} caught up"] = synced[mine] is not None and synced[theirs] is not None
                stall = self.points.get("b stall", {})
                if theirs in stall:
                    a, b = stall[mine], stall[theirs]

                    def alike(*facts):
                        return [f in a for f in facts] == [f in b for f in facts]

                    out[f"b: {mine} leaves and enters caught up as stock"] = alike("left caught up at age",
                                                                                   "caught up again at age")
                    if mode == "serve":
                        # The samples can miss the drop: see the docstring.
                        out[f"b: {mine} takes back its peers as stock"] = alike("all back at age")
                        times = "left caught up at", "caught up again at"
                        if all(t in a and t in b for t in times):
                            out_of, stock_out_of = (x[times[1]] - x[times[0]] for x in (a, b))
                            out[f"b: {mine} is out no longer than stock"] = \
                                out_of <= max(stock_out_of, STOCK_AWAIT) + 30
                        out[f"b: {mine} has the marker that its log says"] = not a["samples against the log"]
                    else:
                        out[f"b: {mine} drops and takes back peers as stock"] = alike("dropped peers at age",
                                                                                     "all back at age")
                    # 20 minutes and a delay of at most 300 s, as the reference.
                    out[f"b: {mine} leaves at the reference's age"] = (
                        1190 <= a.get("left caught up at age", 0) <= 1520)
                    out[f"b: {mine} keeps or regains its producer"] = (
                        "producer lost at age" not in a or "producer back at age" in a)
                    out[f"b: {mine} links again after the stall as stock"] = (
                        (a["links as before, seconds after resume"] is None) ==
                        (b["links as before, seconds after resume"] is None))
                    if group in ("h", "h2"):
                        out[f"b: {mine} reaches the new tip within 30 s of stock"] = (
                            a["seconds to the new tip"] is not None and b["seconds to the new tip"] is not None
                            and a["seconds to the new tip"] <= max(b["seconds to the new tip"], 30) + 30)
                        out[f"b: {mine} closes no more connections than stock"] = (
                            a["closes after resume"] <= b["closes after resume"] + 2)
                arrived = self.points.get("e seconds to the new tip", {})
                if theirs in arrived:
                    out[f"e: {mine} reaches the new tip as stock"] = (
                        arrived[mine] is not None and arrived[theirs] is not None
                        and arrived[mine] <= max(arrived[theirs], 30) + 30)
        return out

    def gsm_events(self):
        """The Genesis State Machine events that each stock subject traced, by second of the run."""
        out = {}
        for subject in self.subjects:
            if subject.mode != "stock":
                continue
            events = out[subject.name] = []
            for line in subject.log.read_text(errors="replace").splitlines():
                if '"ns":"Consensus.GSM.' not in line:
                    continue
                entry = json.loads(line)
                stamp = calendar.timegm(time.strptime(entry["at"][:19], "%Y-%m-%dT%H:%M:%S"))
                events.append([round(stamp - self.began_unix), entry["ns"].rsplit(".", 1)[1]])
        return out


def inside(args, run):
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.mount(b"tmpfs", os.fsencode(run), b"tmpfs", 0, b"mode=700,size=6g"):
        raise cluster.Failure(f"cannot mount a tmpfs: {os.strerror(ctypes.get_errno())}")
    for path, text in (("/etc/resolv.conf", "nameserver 127.0.0.1\n"),
                       ("/etc/hosts", "127.0.0.1 localhost\n::1 localhost\n"),
                       ("/etc/nsswitch.conf", "hosts: files dns\n")):
        source = run / path.rsplit("/", 1)[1]
        source.write_text(text)
        if libc.mount(os.fsencode(source), os.fsencode(os.path.realpath(path)), None,
                      ctypes.c_ulong(4096), None):  # MS_BIND
            raise cluster.Failure(f"cannot bind a lab file over {path}")
    Zone()
    libc.prctl(47, 4, 0, 0, 0)  # PR_CAP_AMBIENT_CLEAR_ALL: the nodes get no capability
    os.umask(0o077)
    lab = Lab(args, run, *inputs())
    report, status = {"harness": {"node": RELEASE, "k": K, "f": F, "stall_s": args.stall,
                                  "marrow": str(args.marrow), "groups": args.groups, "modes": args.modes,
                                  "counts": "boot/public/local/trusted/ledger"}}, 125
    try:
        lab.execute()
        checks = lab.checks()
        report["checks"] = checks
        status = 0 if checks and all(checks.values()) else 1
    except (cluster.Failure, OSError, subprocess.SubprocessError, ValueError, KeyError) as error:
        report["error"] = f"{type(error).__name__}: {error}"
        log(f"failed: {report['error']}")
    finally:
        for subject in lab.subjects:
            subject.stop()
        lab.close()
    report |= {"points": lab.points, "stock_gsm_events": lab.gsm_events(), "timeline": lab.timeline,
               "pass": status == 0}
    if args.keep:
        target = args.keep.resolve()
        target.mkdir(parents=True, exist_ok=True)
        for folder in (s.folder for s in lab.subjects):
            for name in ("node.log", "topology.json", "config.json"):
                if (folder / name).is_file():
                    shutil.copyfile(folder / name, target / f"{folder.name}.{name}")
        for name in ("producer1", "producer2", "upstream"):
            if (run / name / "node.log").is_file():
                shutil.copyfile(run / name / "node.log", target / f"{name}.node.log")
        (target / "report.json").write_text(json.dumps(report, indent=1) + "\n")
    print(json.dumps(report, indent=1), flush=True)
    return status


def parse_args(argv):
    def chosen(allowed):
        def parse(text):
            out = text.split(",")
            if set(out) - set(allowed):
                raise argparse.ArgumentTypeError(f"choose from {','.join(allowed)}")
            return out
        return parse

    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--marrow", type=Path, required=True, help="marrow binary or release prefix")
    parser.add_argument("--node", choices=("10.1.4", "10.5.3"), default=RELEASE,
                        help="release of the stock nodes and of Marrow's profile")
    parser.add_argument("--groups", type=chosen("gpchr"), default=["g", "p", "c"])
    parser.add_argument("--modes", type=chosen(("stock", "run", "serve")), default=["stock", "run", "serve"])
    # A node leaves "caught up" 1,200 s plus 0 to 300 s after the last block; a demotion ends at most
    # 269 s later (release 10). The sample at the end of the stall comes after both.
    parser.add_argument("--stall", type=float, default=1800, help="seconds without a block (0: skip (b))")
    parser.add_argument("--warm-blocks", type=int, default=8, help="blocks before the subjects start")
    parser.add_argument("--first-sync", type=float, default=300, help="limit of the first sync")
    # The stock node reconnects a dropped peer only after the TIME_WAIT of its listening port.
    parser.add_argument("--settle", type=float, default=120, help="seconds after a change before it is read")
    parser.add_argument("--after-restart", type=float, default=180, help="seconds from a restart to its reading")
    parser.add_argument("--recovery", type=float, default=600, help="limit of the recovery after the stall")
    parser.add_argument("--keep", type=Path, help="copy configurations, logs and the report to DIR")
    return parser.parse_args(argv)


def main(argv):
    args = parse_args(argv)
    args.marrow = args.marrow.resolve()
    global RELEASE
    RELEASE = args.node  # before the branch below: the run inside the namespaces needs it
    if MOUNT_MARK in os.environ:
        return inside(args, Path(os.environ.pop(MOUNT_MARK)))
    inputs()  # fetches the pinned programs once, while there is still a network
    mount = tempfile.mkdtemp(prefix="marrow-caught-up.")
    try:
        if subprocess.run([*cluster.UNSHARE, "true"]).returncode:
            log("cannot make private user, network, mount and pid namespaces")
            return 125
        return subprocess.run([*cluster.UNSHARE, sys.executable, os.path.abspath(__file__), *argv],
                              env={**os.environ, MOUNT_MARK: mount}).returncode
    finally:
        os.rmdir(mount)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
