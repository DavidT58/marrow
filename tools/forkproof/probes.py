"""The node-to-client probes of forkproof.py: what a client of two nodes gets at one point, from a
held view, from a chain reader that moves only when asked, and from queries that run while the
chain changes. All questions come from tools/clients/matrix.py (every query that a client of the
release sends, with arguments from the chain) and all documents from tools/state/epoch.py."""

import hashlib
import json
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

TOOLS = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(TOOLS / "cluster"), str(TOOLS / "state"), str(TOOLS / "reference")]
import epoch  # noqa: E402  imports tools/state/n2c before tools/clients joins the path
import n2c  # noqa: E402
import peers  # noqa: E402
import reference  # noqa: E402
import utxo  # noqa: E402
sys.path.append(str(TOOLS / "clients"))
import matrix  # noqa: E402

RELEASE = "10.5.3"
VERSION = 20  # the newest node-to-client version of the release
CONWAY = 6
CHAIN_SYNC = 5
# Seconds of silence that end a result already begun: 10.5.3 ends DebugLedgerConfig one element
# early, and matrix.py waits so long for both answers.
MATRIX_IDLE = 5


class Mismatch(Exception):
    pass


def point_of(block):
    """[slot, hash] of a block as the protocols take it."""
    return [block["slot"], bytes.fromhex(block["hash"])]


def session(path, magic, point=None, timeout=60):
    """A LocalStateQuery session that holds `point` (None: none yet)."""
    return matrix.connect(path, magic, VERSION, timeout, point)


def questions(open_session, credentials):
    """(name, query) of every era query of the release at VERSION, with arguments from the chain
    that `open_session` holds, each also wrapped in GetCBOR, and the accounts `credentials`
    [(0, key hash)] by name."""
    release = matrix.RELEASES[RELEASE]
    chain = matrix.chain_values(open_session, CONWAY)
    found = []
    for tag, label, body in matrix.arguments(release, CONWAY, chain):
        if matrix.supported(release, VERSION, CONWAY, tag):
            name = f"{tag}.{matrix.NAMES[tag]}" + (f"/{label}" if label else "")
            found += [(name, body), (name + "+cbor", [9, body])]
    accounts = [matrix.Credential(c) for c in credentials]
    found += [("10.branch accounts", [10, matrix.era_set(accounts, CONWAY)]),
              ("22.branch deposits", [22, frozenset(accounts)])]
    return found


def answers(held, asked):
    """{name: the result bytes} of `asked` in the held state, and the point of that state."""
    found = {"point": held.query([3])}
    for name, query in asked:
        found[name] = held.result(CONWAY, query)
    return found


def refused(path, magic, point, asked):
    """The names of the questions that the node at `path` answers at `point` by closing the
    connection."""
    names, held = [], None
    for name, query in asked:
        held = held or session(path, magic, point)
        try:
            held.result(CONWAY, query)
        except (OSError, utxo.Bad):
            names.append(name)
            held.socket.close()
            held = None
    if held:
        held.socket.close()
    return names


def different(left, right):
    """The names that two answer sets do not give the same bytes for."""
    return sorted(k for k in left.keys() | right.keys() if left.get(k) != right.get(k))


def acquisitions(path, magic, points):
    """{name: replies} of acquiring each named point, and the tips, on a new session each: the
    reply bytes, and the chain point of the state when one is acquired."""
    found = {}
    requests = [(name, [0, point]) for name, point in points] + [("volatile", [8]),
                                                                 ("immutable", [10])]
    for name, request in requests:
        with session(path, magic) as client:
            client.send(n2c.STATE_QUERY, request)
            reply = client.receive(n2c.STATE_QUERY)
            seen = [reply.hex()]
            if reply == b"\x81\x01":
                seen.append(client.query([3]).hex())
            found[name] = seen
    return found


def reacquire(held, points):
    """The replies of MsgReAcquire of each named point on a session that holds a state, in
    order. After a failure the session holds none, so the next point is a MsgAcquire."""
    found, holding = {}, True
    for name, point in points:
        held.send(n2c.STATE_QUERY, [6 if holding else 0, point])
        reply = held.receive(n2c.STATE_QUERY)
        found[name] = [reply.hex()]
        holding = reply == b"\x81\x01"
        if holding:
            found[name].append(held.query([3]).hex())
    return found


class ChainReader:
    """A node-to-client ChainSync client that asks only when told to, so its position is exact."""

    def __init__(self, path, magic):
        self.socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.socket.settimeout(10)
        self.socket.connect(str(path))
        self.raw, self.streams = bytearray(), {}
        self.pending = False  # a RequestNext has no final reply yet
        self.events = []  # ("back" | "forward", slot, hash) since the position
        self.send(0, [0, {0x8000 | v: [magic, False] for v in range(16, VERSION + 1)}])
        if (reply := self.receive(0))[0] != 1:
            raise Mismatch(f"handshake refused: {reply}")

    def close(self):
        self.socket.close()

    def send(self, protocol, message):
        self.socket.sendall(peers.frame(protocol, message))

    def receive(self, protocol, timeout=10):
        """The next message of `protocol`, or None after `timeout` seconds."""
        deadline = time.monotonic() + timeout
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
            self.socket.settimeout(max(0.001, deadline - time.monotonic()))
            try:
                data = self.socket.recv(1 << 16)
            except TimeoutError:
                return None
            if not data:
                raise OSError("the node closed the ChainSync session")
            self.raw += data
            for number, payload in peers.segments(self.raw):
                self.streams.setdefault(number, bytearray()).extend(payload)

    def request(self):
        if not self.pending:
            self.send(CHAIN_SYNC, [0])
            self.pending = True

    def step(self, timeout=10):
        """The next reply: an event, ("await",), or None without one in `timeout` seconds."""
        self.request()
        message = self.receive(CHAIN_SYNC, timeout)
        if message is None:
            return None
        if message[0] == 1:  # MsgAwaitReply: the reply comes later
            return ("await",)
        self.pending = False
        if message[0] == 2:
            info = peers.block_info(message[1][2])
            event = ("forward", info["slot"], info["hash"])
        elif message[0] == 3:
            event = ("back", message[1][0], message[1][1].hex()) if message[1] else \
                ("back", None, None)
        else:
            raise Mismatch(f"unexpected ChainSync message {message[0]}")
        self.events.append(event)
        return event

    def seek(self, point):
        """Move to `point`: intersect, and take the roll back to it."""
        self.send(CHAIN_SYNC, [4, [point]])
        reply = self.receive(CHAIN_SYNC)
        if reply is None or reply[0] != 5:
            raise Mismatch(f"no intersection at slot {point[0]}: {reply}")
        first = self.step()
        if first != ("back", point[0], point[1].hex()):
            raise Mismatch(f"the first reply after an intersection is {first}")
        self.events.clear()

    def drain(self, quiet=3.0, limit=60):
        """Take replies until none arrives for `quiet` seconds; the events since the position."""
        deadline = time.monotonic() + limit
        while time.monotonic() < deadline:
            reply = self.step(quiet)
            if reply is None:
                break
        return self.events


def apply_events(chain, events):
    """The hashes of `chain` after the reader's events, or an error text."""
    chain = list(chain)
    for kind, _, digest in events:
        if kind == "forward":
            chain.append(digest)
        elif digest is None:
            chain.clear()
        elif digest in chain:
            del chain[chain.index(digest) + 1:]
        else:
            return f"a roll back to {digest[:8]}, which the reader does not have"
    return chain


class Sampler(threading.Thread):
    """Acquire the volatile tip again and again, at most five times a second, and keep what the
    node answers at each point: the full ledger state, the chain dependent state (nonces), the
    whole UTxO set and the stake snapshots. A point that is answered in two ways is torn."""

    QUERIES = (("new epoch state", [12]), ("chain dependent state", [13]), ("utxo", [7]),
               ("stake snapshots", [20, []]))

    def __init__(self, path, magic):
        super().__init__(daemon=True)
        self.path, self.magic = path, magic
        self.seen = {}  # point bytes: {query: SHA-256 of the answer}
        self.torn, self.errors, self.samples = [], [], 0
        self.stopping = threading.Event()

    def run(self):
        while not self.stopping.is_set():
            try:
                with session(self.path, self.magic, timeout=30) as client:
                    while not self.stopping.wait(0.2):
                        self.sample(client)
            except (OSError, utxo.Bad, ValueError) as error:
                self.errors.append(str(error))  # the node is down or restarting
                self.stopping.wait(0.5)

    def sample(self, client):
        client.send(n2c.STATE_QUERY, [8])  # MsgAcquire of the volatile tip
        if (reply := client.receive(n2c.STATE_QUERY)) != b"\x81\x01":
            raise utxo.Bad(f"the volatile tip was not acquired: {reply.hex()}")
        point = bytes(client.query([3]))
        era = n2c.decode(client.query([0, [2, [1]]]))  # GetCurrentEra
        found = {name: hashlib.sha256(client.result(era, query)).hexdigest()
                 for name, query in self.QUERIES}
        client.send(n2c.STATE_QUERY, [5])  # MsgRelease
        self.samples += 1
        if (kept := self.seen.setdefault(point, found)) != found:
            self.torn.append({"point": point.hex(), "queries": different(kept, found)})

    def stop(self):
        self.stopping.set()
        self.join(10)


def agreement(target, control):
    """How the two samplers agree on the points that both observed."""
    common = target.seen.keys() & control.seen.keys()
    wrong = [{"point": point.hex(), "queries": different(target.seen[point], control.seen[point])}
             for point in common if target.seen[point] != control.seen[point]]
    return {"samples": [target.samples, control.samples],
            "points": [len(target.seen), len(control.seen)], "common_points": len(common),
            "different_points": wrong[:8], "torn": (target.torn + control.torn)[:8]}


def chain_bytes(port, magic, first, last):
    """The blocks of the chain from `first` to `last` over node-to-node BlockFetch."""
    with reference.Client(port, magic) as client:
        return list(client.fetch(first, last))


def utxo_rows(path, magic, point):
    """The canonical rows of the whole UTxO set at `point`."""
    with session(path, magic, point) as client:
        return utxo.from_cbor(client.result(CONWAY, [7]))


def start(argv, log, env=None):
    """`python3 argv...` with its output in `log`."""
    with open(log, "wb") as out:
        return subprocess.Popen([sys.executable, *map(str, argv)], stdout=out,
                                stderr=subprocess.STDOUT, env=env)


def lines_of(process, log):
    """The output of `process` once it ends."""
    try:
        process.wait(timeout=600)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()
    return log.read_text(errors="replace").splitlines()


def documents(cli, sockets, magic, config, stem):
    """{name: (marrow-epoch/1 document, report lines)} of the node of each socket at its tip,
    with the cross-checks of epoch.py, all queried at once."""
    env = {**os.environ, "REFERENCE_PROFILE": "private-cluster", "REFERENCE_CONFIG": str(config)}
    running = {}
    for name, path in sockets.items():
        out = stem.with_name(f"{stem.name}-{name}.json")
        running[name] = out, start(
            [TOOLS / "state/epoch.py", "dump", "--cli", cli, "--socket", path, "--magic", magic,
             "--timeout", 120, "--detail", "--out", out], out.with_suffix(".txt"), env)
    found = {}
    for name, (out, process) in running.items():
        lines = lines_of(process, out.with_suffix(".txt"))
        if process.returncode:
            raise Mismatch(f"epoch dump of {name} failed: {lines[-4:]}")
        found[name] = epoch.load(out), lines
    return found


def compare_nodes(cli, control, target, magic, config, point, stem):
    """matrix.py at `point` (every probe of a client of the release, byte for byte) and the epoch
    documents of both nodes, all at once: (the matrix summary, documents())."""
    out = stem.with_name(f"{stem.name}-matrix")
    matrix_log, report = out.with_suffix(".txt"), out.with_suffix(".json")
    process = start([TOOLS / "clients/matrix.py", "--reference", control, "--socket", target,
                     "--magic", magic, "--release", RELEASE, "--point",
                     f"{point[0]}:{point[1].hex()}", "--wait", 30, "--idle", MATRIX_IDLE,
                     "--json", report], matrix_log)
    found = documents(cli, {"control": control, "relay": target}, magic, config, stem)
    lines = lines_of(process, matrix_log)
    if not report.is_file():
        raise Mismatch(f"matrix.py gave no report: {lines[-4:]}")
    document = json.loads(report.read_bytes())
    summary = {"status": process.returncode, "totals": document.get("totals", {})}
    if process.returncode:
        bad = [f"v{e.get('version', '-')} {e['group']}/{e['name']}: {e['verdict']}"
               for e in document["results"] if e["verdict"] not in matrix.GOOD]
        summary.update(failures=bad[:12], failure=document.get("failure"))
    return summary, found


def differences(left, right):
    """The paths at which two epoch documents differ."""
    return [path for path, _, _ in epoch.differences(left, right, "", False, [])]
